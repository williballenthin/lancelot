use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Not,
};

use anyhow::Result;
use log::debug;

#[cfg(feature = "disassembler")]
use crate::analysis::dis;
use crate::{
    aspace::AddressSpace,
    loader::pe::{
        imports,
        imports::{read_best_thunk_data, IMAGE_THUNK_DATA},
        PE,
    },
    module::Permissions,
    RVA, VA,
};

#[cfg(feature = "disassembler")]
pub mod call_targets;
pub mod control_flow_guard;
pub mod entrypoints;
pub mod exports;
pub mod patterns;
pub mod pointers;
pub mod runtime_functions;
pub mod safeseh;

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Debug)]
pub enum ImportedSymbol {
    Ordinal(u32),
    Name(String),
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Debug)]
pub struct Import {
    /// the address of the First Thunk.
    /// that is, the thing that will be referenced by code.
    pub address: VA,
    pub dll:     String,
    pub symbol:  ImportedSymbol,
}

impl std::fmt::Display for Import {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.symbol {
            ImportedSymbol::Ordinal(ord) => write!(f, "{}!#{}", self.dll, ord),
            ImportedSymbol::Name(name) => write!(f, "{}!{}", self.dll, name),
        }
    }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Debug)]
pub enum ThunkTarget {
    Import(Import),
    Function(VA),
}

impl std::fmt::Display for ThunkTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            ThunkTarget::Import(import) => write!(f, "Import({})", import),
            ThunkTarget::Function(va) => write!(f, "Function(0x{:x})", va),
        }
    }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct Thunk {
    /// the address of the function thunk
    pub address: VA,
    pub target:  ThunkTarget,
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub enum Function {
    Local(VA),
    Thunk(Thunk),
    Import(Import),
}

pub fn get_imports(pe: &PE) -> Result<BTreeMap<VA, Import>> {
    let mut imports: BTreeMap<VA, Import> = Default::default();

    if let Some(import_directory) = imports::get_import_directory(pe)? {
        let base_address = pe.module.address_space.base_address;
        let psize = pe.module.arch.pointer_size();
        let mut walked: BTreeSet<VA> = Default::default();

        let descriptors: Vec<_> = imports::read_import_descriptors(pe, import_directory).collect();
        // walk in reverse so that the last descriptor that covers a slot owns it,
        // as when the Windows loader writes each slot in descriptor order.
        for import_descriptor in descriptors.into_iter().rev() {
            let Ok(dll) = pe.module.address_space.relative.read_ascii(import_descriptor.name, 1) else {
                debug!("imports: invalid DLL name: {:#x}", import_descriptor.name);
                continue;
            };
            let dll = dll.to_lowercase();

            for i in 0.. {
                let oft = base_address + import_descriptor.original_first_thunk + (i * psize) as RVA;
                let ft = base_address + import_descriptor.first_thunk + (i * psize) as RVA;

                if !walked.insert(ft) {
                    break;
                }

                match pe.module.read_rva_at_va(ft) {
                    Ok(0x0) | Err(_) => break,
                    Ok(_) => {}
                }

                let symbol = match read_best_thunk_data(pe, oft, ft) {
                    Ok(IMAGE_THUNK_DATA::Function(name_rva)) => {
                        // u16    hint
                        // asciiz name
                        let name = pe.module.address_space.relative.read_ascii(name_rva + 2, 1)?;
                        ImportedSymbol::Name(name)
                    }
                    Ok(IMAGE_THUNK_DATA::Ordinal(ord)) => ImportedSymbol::Ordinal(ord),
                    Err(e) => {
                        debug!("imports: error reading thunk: {}", e);
                        continue;
                    }
                };

                imports.insert(
                    ft,
                    Import {
                        address: ft,
                        dll: dll.to_string(),
                        symbol,
                    },
                );
            }
        }
    }

    Ok(imports)
}

#[cfg(feature = "disassembler")]
pub fn find_thunks(pe: &PE, imports: &BTreeMap<VA, Import>, functions: &BTreeSet<VA>) -> Result<BTreeMap<VA, Thunk>> {
    use super::dis::get_operand_xref;

    let mut thunks: BTreeMap<VA, Thunk> = Default::default();
    let decoder = dis::get_disassembler(&pe.module)?;

    for &function in functions.iter() {
        if let Ok(insn_buf) = pe.module.address_space.read_bytes(function, 0x10) {
            if let Ok(Some(insn)) = dis::decode(&decoder, &insn_buf) {
                if insn.mnemonic != zydis::Mnemonic::JMP {
                    continue;
                }

                let op = dis::get_first_operand(&insn).expect("JMP has no target");

                if let Ok(Some(target)) = get_operand_xref(&pe.module, function, &insn, op) {
                    match target {
                        dis::Target::Direct(target) => {
                            let thunk = if let Some(import) = imports.get(&target) {
                                Thunk {
                                    address: function,
                                    target:  ThunkTarget::Import(import.clone()),
                                }
                            } else if functions.contains(&target) {
                                Thunk {
                                    address: function,
                                    target:  ThunkTarget::Function(target),
                                }
                            } else {
                                if pe.module.probe_va(target, Permissions::X).not() {
                                    continue;
                                }

                                // not a function found at this location yet.
                                // but that should be ok. this is newly discovered code.
                                Thunk {
                                    address: function,
                                    target:  ThunkTarget::Function(target),
                                }
                            };
                            debug!("thunk: {:#x} -> {:}", thunk.address, thunk.target);
                            thunks.insert(thunk.address, thunk);
                        }
                        dis::Target::Indirect(_) => {
                            // unable to resolve, such as `jmp [0x0]` or `jmp eax`
                            continue;
                        }
                    }
                }
            }
        }
    }

    Ok(thunks)
}

/// The function starts that the file format describes:
/// the entry point, exports, SafeSEH handlers, runtime functions (.pdata), and CFG functions.
pub fn find_structured_function_starts(pe: &PE) -> Result<BTreeSet<VA>> {
    let mut function_starts: BTreeSet<VA> = Default::default();
    function_starts.extend(crate::analysis::pe::entrypoints::find_pe_entrypoint(pe)?);
    function_starts.extend(crate::analysis::pe::exports::find_pe_exports(pe)?);
    function_starts.extend(crate::analysis::pe::safeseh::find_pe_safeseh_handlers(pe)?);
    function_starts.extend(crate::analysis::pe::runtime_functions::find_pe_runtime_functions(pe)?);
    function_starts.extend(crate::analysis::pe::control_flow_guard::find_pe_cfguard_functions(pe)?);
    Ok(function_starts)
}

/// Possible function starts found by heuristics: the targets of call instructions, and function prologues.
/// These may not be code, so check them, such as with `heuristics::is_probably_code`.
#[cfg(feature = "disassembler")]
pub fn find_function_start_candidates(pe: &PE) -> Result<BTreeSet<VA>> {
    let mut candidates = crate::analysis::pe::call_targets::find_pe_call_targets(pe)?;
    candidates.extend(crate::analysis::pe::patterns::find_function_prologues(pe)?);
    Ok(candidates)
}

#[cfg(feature = "disassembler")]
pub fn find_functions(pe: &PE) -> Result<Vec<Function>> {
    use crate::analysis::heuristics;

    let mut function_starts = find_structured_function_starts(pe)?;

    // the following are heuristics,
    // so ensure the found addresses look like code.
    let decoder = dis::get_disassembler(&pe.module)?;
    function_starts.extend(
        find_function_start_candidates(pe)?
            .into_iter()
            .filter(|&va| heuristics::is_probably_code(&pe.module, &decoder, va)),
    );

    find_functions_from_starts(pe, function_starts)
}

/// Collect the local functions, thunks, and imports, given the function starts.
/// The targets of thunks become function starts, too.
#[cfg(feature = "disassembler")]
pub fn find_functions_from_starts(pe: &PE, mut function_starts: BTreeSet<VA>) -> Result<Vec<Function>> {
    let imports = get_imports(pe)?;
    debug!("imports: found {} imports", imports.len());
    for (va, import) in imports.iter() {
        debug!("imports: {va:#x}: {import}");
    }

    // ensure that all functions pointed to by a thunk are a function.
    // some of these target functions may not be recongized by other passes.
    //
    // we keep searching until we reach a fixed point,
    // to ensure we account for thunks to thunks to functions.
    let mut thunk_candidates = function_starts.clone();
    let mut thunks: BTreeMap<VA, Thunk> = Default::default();
    while thunk_candidates.is_empty().not() {
        let confirmed_thunks = find_thunks(pe, &imports, &thunk_candidates)?;

        // these are all the addresses pointed to by thunks,
        // which we need to ensure are functions.
        let function_thunk_targets = confirmed_thunks
            .values()
            .filter_map(|thunk| match thunk.target {
                ThunkTarget::Function(target) => Some(target),
                ThunkTarget::Import(_) => None,
            })
            .collect::<Vec<VA>>();

        thunks.extend(confirmed_thunks);

        let mut next_candidates: BTreeSet<VA> = Default::default();
        for &target in function_thunk_targets.iter() {
            if function_starts.insert(target) {
                debug!("found new function candidate from thunk target: 0x{target:x}");
                next_candidates.insert(target);
                // next loop we'll check if this target is a thunk, too.
            }
        }

        debug!("found {} thunk candidates this round", next_candidates.len());
        thunk_candidates = next_candidates;
    }

    debug!("functions: found {} function candidates", function_starts.len());
    debug!("functions: found {} thunks", thunks.len());

    for function_start in function_starts.iter() {
        debug!("functions: function candidate: {function_start:#x}");
    }

    let function_starts: Vec<_> = function_starts
        .difference(&thunks.keys().cloned().collect())
        .cloned()
        .collect();
    debug!("functions: found {} functions", function_starts.len());

    let mut functions: Vec<Function> = Default::default();
    functions.extend(function_starts.iter().map(|&f| Function::Local(f)));
    functions.extend(thunks.values().cloned().map(Function::Thunk));
    functions.extend(imports.values().cloned().map(Function::Import));
    functions.sort_unstable();

    Ok(functions)
}

#[cfg(feature = "disassembler")]
pub fn find_function_starts(pe: &PE) -> Result<Vec<VA>> {
    Ok(local_and_thunk_starts(find_functions(pe)?))
}

/// Like `find_function_starts`, given the function starts, such as from `find_functions_from_starts`.
#[cfg(feature = "disassembler")]
pub fn find_function_starts_from(pe: &PE, function_starts: BTreeSet<VA>) -> Result<Vec<VA>> {
    Ok(local_and_thunk_starts(find_functions_from_starts(pe, function_starts)?))
}

#[cfg(feature = "disassembler")]
fn local_and_thunk_starts(functions: Vec<Function>) -> Vec<VA> {
    functions
        .into_iter()
        .filter_map(|f| match f {
            Function::Local(va) => Some(va),
            Function::Thunk(Thunk { address: va, .. }) => Some(va),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::{
        analysis::pe::{get_imports, Import},
        loader::pe::{imports, PE},
        rsrc::*,
        VA,
    };
    use anyhow::Result;

    fn get_k32_imports_without_first_descriptor() -> Result<BTreeMap<VA, Import>> {
        let buf = get_buf(Rsrc::K32);
        let pe = PE::from_bytes(&buf)?;
        let import_directory = imports::get_import_directory(&pe)?.unwrap();
        let first = imports::read_import_descriptors(&pe, import_directory).next().unwrap();
        let dll = first.read_name(&pe)?.to_lowercase();

        let all = get_imports(&pe)?;
        let rest: BTreeMap<VA, Import> = all.clone().into_iter().filter(|(_, i)| i.dll != dll).collect();
        assert!(!rest.is_empty());
        assert!(rest.len() < all.len());
        Ok(rest)
    }

    #[test]
    fn k32_import_dll_name_not_mapped() -> Result<()> {
        let expected = get_k32_imports_without_first_descriptor()?;

        // the Name field of the first import descriptor is at file offset 0x9b0b4.
        let mut buf = get_buf(Rsrc::K32);
        assert_eq!(&buf[0x9b0b4..0x9b0b8], &[0xb2, 0xfc, 0x09, 0x00]);
        buf[0x9b0b4..0x9b0b8].copy_from_slice(&0x7fff0000u32.to_le_bytes());
        let pe = PE::from_bytes(&buf)?;

        assert_eq!(get_imports(&pe)?, expected);

        Ok(())
    }

    #[test]
    fn k32_import_first_thunk_not_mapped() -> Result<()> {
        let expected = get_k32_imports_without_first_descriptor()?;

        // the FirstThunk field of the first import descriptor is at file offset 0x9b0b8.
        let mut buf = get_buf(Rsrc::K32);
        assert_eq!(&buf[0x9b0b8..0x9b0bc], &[0x18, 0x89, 0x07, 0x00]);
        buf[0x9b0b8..0x9b0bc].copy_from_slice(&0x7fff0000u32.to_le_bytes());
        let pe = PE::from_bytes(&buf)?;

        assert_eq!(get_imports(&pe)?, expected);

        Ok(())
    }

    #[test]
    fn nop_import_directory_at_rva_0() -> Result<()> {
        let buf = get_buf(Rsrc::NOP);
        assert!(!get_imports(&PE::from_bytes(&buf)?)?.is_empty());

        // the VirtualAddress of the import data directory is at file offset 0x158.
        let mut buf = buf;
        assert_eq!(&buf[0x158..0x15c], &0x6e58u32.to_le_bytes());
        buf[0x158..0x15c].copy_from_slice(&[0, 0, 0, 0]);
        let pe = PE::from_bytes(&buf)?;

        assert!(get_imports(&pe)?.is_empty());

        Ok(())
    }

    #[test]
    fn k32_kernel_image_base_thunk_past_end_of_address_space() -> Result<()> {
        let base: VA = 0xFFFF_F800_0000_0000;
        let thunk: u64 = 0x7FFF_FFFF_0000_0000;

        // the ImageBase is at file offset 0x118.
        // the first FirstThunk and OriginalFirstThunk entries are at file offsets 0x76f18 and 0x9cfb0.
        let mut buf = get_buf(Rsrc::K32);
        assert_eq!(&buf[0x118..0x120], &0x1_8000_0000u64.to_le_bytes());
        assert_eq!(&buf[0x76f18..0x76f20], &0x9fc8au64.to_le_bytes());
        assert_eq!(&buf[0x9cfb0..0x9cfb8], &0x9fc8au64.to_le_bytes());
        buf[0x118..0x120].copy_from_slice(&base.to_le_bytes());
        buf[0x76f18..0x76f20].copy_from_slice(&thunk.to_le_bytes());
        buf[0x9cfb0..0x9cfb8].copy_from_slice(&thunk.to_le_bytes());
        let pe = PE::from_bytes(&buf)?;

        let imports = get_imports(&pe)?;
        assert!(!imports.contains_key(&(base + 0x78918)));
        assert!(imports.contains_key(&(base + 0x78920)));

        Ok(())
    }
}
