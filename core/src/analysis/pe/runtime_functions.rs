#![allow(clippy::nonstandard_macro_braces)] // clippy bug, see https://github.com/rust-lang/rust-clippy/issues/7434

/// > Table-based exception handling requires a table entry for all functions
/// > that allocate stack space or call another function (for example, nonleaf
/// > functions). The RUNTIME_FUNCTION structure must be DWORD aligned in
/// > memory. All addresses are image relative, that is, they're 32-bit offsets
/// > from the starting address of the image that contains the function table
/// > entry. These entries are sorted, and put in the .pdata section of a PE32+
/// > image.
///
/// ref: https://docs.microsoft.com/en-us/cpp/build/exception-handling-x64
/// ref: https://stackoverflow.com/questions/19808172/struct-runtime-function
use anyhow::Result;
use log::debug;
use thiserror::Error;

use crate::{
    arch::Arch,
    aspace::AddressSpace,
    loader::{pe, pe::PE},
    module::Permissions,
    RVA, VA,
};
use byteorder::ByteOrder;

#[derive(Debug, Error)]
pub enum RuntimeFunctionError {
    #[error("Invalid RUNTIME_FUNCTION")]
    InvalidRuntimeFunction,
    #[error("Unsupported UNWIND_INFO version")]
    UnsupportedUnwindInfoVersion,
    #[error("Invalid UNWIND_INFO")]
    InvalidUnwindInfo,
}

#[allow(dead_code)]
enum UnwindInfoData {
    ExceptionHandler { rva: RVA },
    ChainedUnwindInfo(RuntimeFunction),
}

#[allow(dead_code)]
struct UnwindInfo {
    version:               u8,
    flags:                 u8,
    prologue_size:         u8,
    code_count:            u8,
    frame_register:        u8,
    frame_register_offset: u8,
    unwind_codes:          Vec<u16>,
    data:                  UnwindInfoData,
}

#[allow(dead_code)]
struct RuntimeFunction {
    function_start:      VA,
    function_end:        VA,
    unwind_info_address: VA,
}

/// Read the RUNTIME_FUNCTION structure at the given address.
/// Returns None for an entry filled with zeros.
///
/// Errors:
///   - PageMapError - if the structure is not mapped.
fn read_runtime_function(pe: &PE, offset: VA) -> Result<Option<RuntimeFunction>> {
    let function_start = pe.module.address_space.read_u32(offset)? as RVA;
    let function_end = pe.module.address_space.read_u32(offset + 4)? as RVA;
    let unwind_info_rva = pe.module.address_space.read_u32(offset + 8)? as RVA;

    if function_start == 0x0 || function_end == 0x0 || unwind_info_rva == 0x0 {
        return Ok(None);
    }

    let base_address = pe.module.address_space.base_address;

    Ok(Some(RuntimeFunction {
        function_start:      base_address + function_start,
        function_end:        base_address + function_end,
        unwind_info_address: base_address + unwind_info_rva,
    }))
}

fn validate_runtime_function(pe: &PE, runtime_function: &RuntimeFunction) -> Result<()> {
    if !pe.module.probe_va(runtime_function.function_start, Permissions::X) {
        return Err(RuntimeFunctionError::InvalidRuntimeFunction.into());
    }

    if !pe.module.probe_va(runtime_function.unwind_info_address, Permissions::R) {
        return Err(RuntimeFunctionError::InvalidRuntimeFunction.into());
    }

    Ok(())
}

fn read_unwind_info(pe: &PE, offset: VA) -> Result<UnwindInfo> {
    let hdr = pe.module.address_space.read_bytes(offset, 4)?;
    let version = hdr[0] & 0b0000_0111;
    let flags = (hdr[0] & 0b1111_1000) >> 3;

    // version 2 is not documented by microsoft,
    // but referenced and explained here:
    // https://sourceware.org/legacy-ml/gdb-patches/2013-12/msg00097.html
    if version != 0x1 && version != 0x2 {
        return Err(RuntimeFunctionError::UnsupportedUnwindInfoVersion.into());
    }

    let prologue_size = hdr[1];
    let code_count = hdr[2];
    let frame_register = hdr[3] & 0b0000_1111;
    let frame_register_offset = (hdr[3] & 0b1111_0000) >> 4;

    let unwind_codes = pe
        .module
        .address_space
        .read_bytes(offset + 4, 2 * code_count as usize)?
        .windows(2)
        .map(byteorder::LittleEndian::read_u16)
        .collect();

    // https://docs.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlvirtualunwind
    const UNW_FLAG_CHAININFO: u8 = 0x4;

    let data_address = offset + 4 + 2 * code_count as RVA;
    let data = if flags == UNW_FLAG_CHAININFO {
        // > If the UNW_FLAG_CHAININFO flag is set,
        // > then an unwind info structure is a secondary one,
        // > and the shared exception-handler/chained-info
        // > address field contains the primary unwind information.
        //
        // > An UNWIND_INFO item that has UNW_FLAG_CHAININFO set
        // > can contain a RUNTIME_FUNCTION entry whose UNWIND_INFO
        // > item also has UNW_FLAG_CHAININFO set, sometimes called
        // > multiple shrink-wrapping. Eventually, the chained
        // > unwind info pointers arrive at an UNWIND_INFO item that
        // > has UNW_FLAG_CHAININFO cleared. This item is the
        // > primary UNWIND_INFO item, which points to the actual
        // > procedure entry point.
        //
        // https://docs.microsoft.com/en-us/cpp/build/exception-handling-x64?view=vs-2019#chained-unwind-info-structures
        match read_runtime_function(pe, data_address)? {
            Some(runtime_function) => {
                validate_runtime_function(pe, &runtime_function)?;
                UnwindInfoData::ChainedUnwindInfo(runtime_function)
            }
            None => return Err(RuntimeFunctionError::InvalidUnwindInfo.into()),
        }
    } else {
        UnwindInfoData::ExceptionHandler {
            rva: pe.module.address_space.read_u32(data_address)? as RVA,
        }
    };

    Ok(UnwindInfo {
        version,
        flags,
        prologue_size,
        code_count,
        frame_register,
        frame_register_offset,
        unwind_codes,
        data,
    })
}

// the AMD64 unwinder stops after this many chained UNWIND_INFO structures.
// ref: https://github.com/dotnet/runtime/blob/6d574553e558082e62acb45eec182efb57f44762/src/coreclr/unwinder/amd64/unwinder.cpp#L409
const UNWIND_CHAIN_LIMIT: usize = 32;

/// Validate the RUNTIME_FUNCTION read from the given address and follow its
/// chained UNWIND_INFO to the start of the function.
fn read_function_start(pe: &PE, va: VA, runtime_function: RuntimeFunction) -> Result<VA> {
    validate_runtime_function(pe, &runtime_function)?;

    debug!("pdata: found RUNTIME_FUNCTION@{:#x}", va);
    let mut unwind_info = read_unwind_info(pe, runtime_function.unwind_info_address)?;

    debug!(
        "pdata: RUNTIME_FUNCTION@{:#x} with UNWIND_INFO@{:#x}",
        va, runtime_function.unwind_info_address
    );

    // if the UNWIND_INFO is chained,
    // keep following it until it reaches the "primary entry".
    let mut function_start = runtime_function.function_start;
    let mut unwind_info_address = runtime_function.unwind_info_address;
    let mut chain_count = 0;
    while let UnwindInfoData::ChainedUnwindInfo(runtime_function) = unwind_info.data {
        chain_count += 1;
        if chain_count > UNWIND_CHAIN_LIMIT {
            return Err(RuntimeFunctionError::InvalidUnwindInfo.into());
        }

        debug!(
            "pdata: UNWIND_INFO@{:#x} chained to {:#x}",
            unwind_info_address, runtime_function.unwind_info_address
        );

        unwind_info = read_unwind_info(pe, runtime_function.unwind_info_address)?;

        function_start = runtime_function.function_start;
        unwind_info_address = runtime_function.unwind_info_address
    }

    if !pe.module.probe_va(function_start, Permissions::X) {
        return Err(RuntimeFunctionError::InvalidRuntimeFunction.into());
    }

    debug!(
        "pdata: RUNTIME_FUNCTION@{:#x} points to function {:#x}",
        va, function_start
    );

    Ok(function_start)
}

pub fn find_pe_runtime_functions(pe: &PE) -> Result<Vec<VA>> {
    let mut ret = vec![];

    if !matches!(pe.module.arch, Arch::X64) {
        return Ok(ret);
    }

    if let Ok(Some(exception_directory)) = pe.get_data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        #[allow(non_upper_case_globals)]
        const sizeof_RUNTIME_FUNCTION: usize = 4 * 3;

        for va in (exception_directory.address..exception_directory.address.saturating_add(exception_directory.size))
            .step_by(sizeof_RUNTIME_FUNCTION)
        {
            let runtime_function = match read_runtime_function(pe, va) {
                Ok(Some(runtime_function)) => runtime_function,
                Ok(None) => {
                    // just read an entry filled with zeros.
                    //
                    // incrementally linked binaries pad the exception directory
                    // with zero entries (possibly hundreds, at the front), with
                    // the real entries following. so don't treat a zero entry as
                    // the end of the table: skip it and keep scanning. the loop
                    // ends at the directory size or at the first entry that is
                    // not mapped, so this always terminates.
                    continue;
                }
                Err(e) => {
                    // the table cannot continue past the end of mapped memory.
                    debug!("pdata: RUNTIME_FUNCTION@{:#x} not mapped: {}", va, e);
                    break;
                }
            };

            match read_function_start(pe, va, runtime_function) {
                Ok(function_start) => ret.push(function_start),
                Err(e) => {
                    // such as a packed program, whose exception directory
                    // describes code that hasn't been unpacked yet.
                    // skip the entry rather than failing the whole analysis.
                    debug!("pdata: invalid RUNTIME_FUNCTION@{:#x}: {}", va, e);
                    continue;
                }
            }
        }
    }

    Ok(ret)
}

#[cfg(test)]
mod tests {
    use crate::rsrc::*;
    use anyhow::Result;

    #[test]
    fn k32() -> Result<()> {
        let buf = get_buf(Rsrc::K32);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::runtime_functions::find_pe_runtime_functions(&pe)?;
        assert_eq!(1800, fns.len());

        assert_eq!(fns[0], 0x180001010);

        Ok(())
    }

    #[test]
    fn k32_unwind_info_chain_cycle() -> Result<()> {
        let buf = get_buf(Rsrc::K32);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;
        let mut expected = crate::analysis::pe::runtime_functions::find_pe_runtime_functions(&pe)?;
        assert_eq!(1800, expected.len());
        // two RUNTIME_FUNCTIONs resolve to the function at 0x180001068:
        // the second entry directly, and one more through a chained UNWIND_INFO.
        assert_eq!(2, expected.iter().filter(|&&va| va == 0x180001068).count());
        expected.retain(|&va| va != 0x180001068);

        // the UNWIND_INFO of 0x180001068 is at file offset 0x86f10 (RVA 0x88910).
        // set UNW_FLAG_CHAININFO, no unwind codes, and a chained RUNTIME_FUNCTION
        // that points back to the same UNWIND_INFO.
        let mut buf = buf;
        assert_eq!(
            &buf[0x86f10..0x86f20],
            &[0x01, 0x1c, 0x0a, 0x00, 0x1c, 0x34, 0x12, 0x00, 0x1c, 0x92, 0x15, 0xf0, 0x13, 0xe0, 0x11, 0xd0][..]
        );
        buf[0x86f10..0x86f20].copy_from_slice(&[
            0x21, 0x1c, 0x00, 0x00, 0x68, 0x10, 0x00, 0x00, 0x0e, 0x13, 0x00, 0x00, 0x10, 0x89, 0x08, 0x00,
        ]);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::runtime_functions::find_pe_runtime_functions(&pe)?;
        assert_eq!(expected, fns);

        Ok(())
    }

    #[test]
    fn tiny() -> Result<()> {
        let buf = get_buf(Rsrc::TINY);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::runtime_functions::find_pe_runtime_functions(&pe)?;
        assert_eq!(0, fns.len());

        Ok(())
    }

    #[test]
    fn cpp1() -> Result<()> {
        let buf = get_buf(Rsrc::CPP1);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        // cpp1.exe_ is incrementally linked: its exception directory starts
        // with hundreds of zero entries, with the real entries after.
        let fns = crate::analysis::pe::runtime_functions::find_pe_runtime_functions(&pe)?;
        assert_eq!(131, fns.len());

        Ok(())
    }

    #[test]
    fn nop() -> Result<()> {
        let buf = get_buf(Rsrc::NOP);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::runtime_functions::find_pe_runtime_functions(&pe)?;
        assert_eq!(0, fns.len());

        Ok(())
    }

    #[test]
    fn mimi() -> Result<()> {
        let buf = get_buf(Rsrc::MIMI);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::runtime_functions::find_pe_runtime_functions(&pe)?;
        assert_eq!(0, fns.len());

        Ok(())
    }
}
