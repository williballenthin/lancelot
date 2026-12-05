//! Parse the PE SafeSEH table for references to valid exception handler
//! functions.
//!
//! This table referenced by the Load Config directory.
//! The reference consists of: (offset: VA, count: u32/u64).
//! The table is simply an array of RVAs to function start addresses.
//!
//! Therefore, we can follow the table reference and walk the array, pulling out
//! functions.
//!
//! Bail if the table reference, table, or any of its entries don't make sense.
//!
//! references:
//!   - https://docs.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-image_load_config_directory32
//!   - https://docs.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-image_load_config_directory64

use anyhow::Result;
use log::debug;

use crate::{
    arch::Arch,
    aspace::AddressSpace,
    loader::{pe, pe::PE},
    module::Permissions,
    VA,
};

pub fn find_pe_safeseh_handlers(pe: &PE) -> Result<Vec<VA>> {
    let mut ret = vec![];

    if let Ok(Some(load_config_directory)) = pe.get_data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
        debug!("load config directory: {:#x}", load_config_directory.address);

        if let Err(e) = read_safeseh_handlers(pe, load_config_directory.address, &mut ret) {
            debug!("failed to read load config: {}", e);
        }
    }

    Ok(ret)
}

fn read_safeseh_handlers(pe: &PE, load_config_address: VA, ret: &mut Vec<VA>) -> Result<()> {
    // offsets defined here:
    // https://docs.microsoft.com/en-us/windows/desktop/debug/pe-format#load-configuration-directory

    // according to IDA, the first DWORD is `Size` not `Characteristics` (unused).
    let size = pe.module.address_space.read_u32(load_config_address)?;

    // max offset into the config directory that we'll read.
    let max_config_directory_offset = match pe.module.arch {
        // CFG flags
        Arch::X32 => 0x48,
        Arch::X64 => 0x70,
    };

    if max_config_directory_offset > size {
        debug!("no SafeSEH table: load config directory too small");
        return Ok(());
    }

    let sehandler_table_va: VA = match pe.module.arch {
        Arch::X32 => pe.module.read_va_at_va(load_config_address + 0x40)?,
        Arch::X64 => pe.module.read_va_at_va(load_config_address + 0x60)?,
    };
    if sehandler_table_va == 0 {
        debug!("SafeSEH table empty");
        return Ok(());
    };
    debug!("SafeSEH table: {:#x}", sehandler_table_va);

    let sehandler_table_count = match pe.module.arch {
        Arch::X32 => pe.module.address_space.read_u32(load_config_address + 0x44)? as u64,
        Arch::X64 => pe.module.address_space.read_u64(load_config_address + 0x68)?,
    };
    debug!("SafeSEH table count: {:#x}", sehandler_table_count);

    let mut offset = sehandler_table_va;
    for _ in 0..sehandler_table_count {
        let target = match pe.module.address_space.read_u32(offset) {
            Ok(target) => target,
            Err(_) => {
                debug!("failed to read SafeSEH table entry: {:#x}", offset);
                break;
            }
        };
        let target = pe.module.address_space.base_address + target as u64;

        if pe.module.probe_va(target, Permissions::X) {
            ret.push(target);
        } else {
            debug!("unexpected non-executable SafeSEH target: {:#x}", target);
            break;
        }
        offset += 4;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::rsrc::*;
    use anyhow::Result;

    #[test]
    fn k32() -> Result<()> {
        let buf = get_buf(Rsrc::K32);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::safeseh::find_pe_safeseh_handlers(&pe)?;
        assert_eq!(0, fns.len());

        Ok(())
    }

    #[test]
    fn tiny() -> Result<()> {
        let buf = get_buf(Rsrc::TINY);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::safeseh::find_pe_safeseh_handlers(&pe)?;
        assert_eq!(0, fns.len());

        Ok(())
    }

    #[test]
    fn cpp1() -> Result<()> {
        let buf = get_buf(Rsrc::CPP1);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::safeseh::find_pe_safeseh_handlers(&pe)?;
        assert_eq!(0, fns.len());

        Ok(())
    }

    #[test]
    fn nop() -> Result<()> {
        let buf = get_buf(Rsrc::NOP);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::safeseh::find_pe_safeseh_handlers(&pe)?;
        assert_eq!(2, fns.len());

        Ok(())
    }

    #[test]
    fn mimi() -> Result<()> {
        let buf = get_buf(Rsrc::MIMI);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::safeseh::find_pe_safeseh_handlers(&pe)?;
        assert_eq!(0, fns.len());

        Ok(())
    }

    #[test]
    fn k32_table_of_u32_rvas() -> Result<()> {
        // point the x64 SEHandlerTable at the k32 export address table, from
        // its third entry. the next six entries are RVAs into .text.
        let mut buf = get_buf(Rsrc::K32);
        assert_eq!(&buf[0x74c40..0x74c50], &[0u8; 0x10]);
        assert_eq!(
            &buf[0x8d590..0x8d5a8],
            &[
                0x80, 0xd6, 0x01, 0x00, 0xd0, 0x83, 0x01, 0x00, 0xc0, 0x01, 0x02, 0x00, 0xe0, 0x09, 0x01, 0x00, 0xf0,
                0x13, 0x02, 0x00, 0x00, 0x14, 0x02, 0x00,
            ]
        );
        buf[0x74c40..0x74c48].copy_from_slice(&0x1_8008_ef90u64.to_le_bytes());
        buf[0x74c48..0x74c50].copy_from_slice(&6u64.to_le_bytes());
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::safeseh::find_pe_safeseh_handlers(&pe)?;
        assert_eq!(
            fns,
            vec![
                0x1_8001_d680,
                0x1_8001_83d0,
                0x1_8002_01c0,
                0x1_8001_09e0,
                0x1_8002_13f0,
                0x1_8002_1400
            ]
        );

        Ok(())
    }

    #[test]
    fn k32_load_config_not_mapped() -> Result<()> {
        // move the LOAD_CONFIG directory RVA from 0x765e0 to 0x7fff0000,
        // past the end of the image.
        let mut buf = get_buf(Rsrc::K32);
        assert_eq!(&buf[0x1c0..0x1c4], &0x765e0u32.to_le_bytes());
        buf[0x1c0..0x1c4].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        let fns = crate::analysis::pe::safeseh::find_pe_safeseh_handlers(&pe)?;
        assert_eq!(0, fns.len());

        Ok(())
    }
}
