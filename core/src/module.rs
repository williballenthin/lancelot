#![allow(clippy::nonstandard_macro_braces)] // clippy bug, see https://github.com/rust-lang/rust-clippy/issues/7434

use anyhow::Result;
use bitflags::bitflags;
use thiserror::Error;

use crate::{
    arch::Arch,
    aspace::{AbsoluteAddressSpace, AddressSpace},
    pagemap::PageMapError::NotMapped,
    RVA, VA,
};

#[derive(Error, Debug)]
pub enum ModuleError {
    #[error("invalid address: {0:#x}")]
    InvalidAddress(u64),
}

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Permissions: u8 {
        const R = 0b0000_0001;
        const W = 0b0000_0010;
        const X = 0b0000_0100;
        const RW = Self::R.bits() | Self::W.bits();
        const RX = Self::R.bits() | Self::X.bits();
        const WX = Self::W.bits() | Self::X.bits();
        const RWX = Self::R.bits() | Self::W.bits() | Self::X.bits();
    }
}

impl std::fmt::Display for Permissions {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        if self.intersects(Permissions::R) {
            write!(f, "R")?;
        }
        if self.intersects(Permissions::W) {
            write!(f, "W")?;
        }
        if self.intersects(Permissions::X) {
            write!(f, "X")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Section {
    // source data, from the PE file, relative to file start.
    pub physical_range: std::ops::Range<RVA>,
    // as mapped into memory with absolute addresses.
    pub virtual_range:  std::ops::Range<VA>,
    pub permissions:    Permissions,
    pub name:           String,
}

/// An address space, as a file would be loaded into memory.
///
/// This has an associated architecture (e.g. x32 or x64),
/// base address, and collection of sections.
/// This is the information that we'd expect to be common across formats.
#[derive(Clone)]
pub struct Module {
    pub arch:          Arch,
    pub sections:      Vec<Section>,
    pub address_space: AbsoluteAddressSpace,
}

impl Module {
    pub fn read_va_at_rva(&self, offset: RVA) -> Result<VA> {
        match self.arch {
            Arch::X32 => Ok(self.address_space.relative.read_u32(offset)? as VA),
            Arch::X64 => Ok(self.address_space.relative.read_u64(offset)? as VA),
        }
    }

    pub fn read_rva_at_rva(&self, offset: RVA) -> Result<RVA> {
        match self.arch {
            Arch::X32 => Ok(self.address_space.relative.read_u32(offset)? as RVA),
            Arch::X64 => Ok(self.address_space.relative.read_u64(offset)? as RVA),
        }
    }

    pub fn read_va_at_va(&self, offset: VA) -> Result<VA> {
        match self.arch {
            Arch::X32 => Ok(self.address_space.read_u32(offset)? as VA),
            Arch::X64 => Ok(self.address_space.read_u64(offset)? as VA),
        }
    }

    pub fn read_rva_at_va(&self, offset: VA) -> Result<RVA> {
        match self.arch {
            Arch::X32 => Ok(self.address_space.read_u32(offset)? as RVA),
            Arch::X64 => Ok(self.address_space.read_u64(offset)? as RVA),
        }
    }

    pub fn probe_va(&self, offset: VA, perm: Permissions) -> bool {
        if self.sections.len() <= 32 {
            return self
                .sections
                .iter()
                .any(|section| section.virtual_range.contains(&offset) && section.permissions.intersects(perm));
        }

        // Large section tables (e.g. COFF object files with thousands of COMDAT sections)
        // are laid out in non-overlapping ascending virtual_range order.
        let idx = self.sections.partition_point(|s| s.virtual_range.start <= offset);
        if idx > 0 {
            let section = &self.sections[idx - 1];
            section.virtual_range.contains(&offset) && section.permissions.intersects(perm)
        } else {
            false
        }
    }

    pub fn probe_rva(&self, offset: RVA, perm: Permissions) -> bool {
        let va = self.address_space.base_address + offset;
        self.probe_va(va, perm)
    }

    /// Is the memory at the given VA backed by data in the module?
    ///
    /// This is false for the part of a section past its raw data,
    /// such as uninitialized data or the region that UPX unpacks into.
    pub fn is_in_image(&self, offset: VA) -> bool {
        if self.sections.len() <= 32 {
            return self.sections.iter().any(|section| {
                section.virtual_range.contains(&offset)
                    && offset - section.virtual_range.start < section.physical_range.end - section.physical_range.start
            });
        }

        let idx = self.sections.partition_point(|s| s.virtual_range.start <= offset);
        if idx > 0 {
            let section = &self.sections[idx - 1];
            section.virtual_range.contains(&offset)
                && offset - section.virtual_range.start < section.physical_range.end - section.physical_range.start
        } else {
            false
        }
    }

    pub fn file_offset(&self, va: VA) -> Result<usize> {
        if let Some(sec) = self.sections.iter().find(|&sec| sec.virtual_range.contains(&va)) {
            let offset = va - sec.virtual_range.start;
            Ok((offset + sec.physical_range.start) as usize)
        } else {
            Err(NotMapped.into())
        }
    }

    pub fn virtual_address(&self, file_offset: u64) -> Result<VA> {
        self.sections
            .iter()
            .find(|&sec| sec.physical_range.contains(&(file_offset)))
            .map(|sec| {
                let section_offset = file_offset - sec.physical_range.start;
                sec.virtual_range.start + section_offset
            })
            .ok_or_else(|| NotMapped.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aspace::RelativeAddressSpace;

    #[test]
    fn probe_and_is_in_image_many_sections() {
        let base: VA = 0x2000_0000;
        let sections: Vec<Section> = (0..64u64)
            .map(|i| {
                let start = base + i * 0x2000;
                Section {
                    physical_range: (i * 0x1000)..(i * 0x1000 + 0x800),
                    virtual_range:  start..(start + 0x1000),
                    permissions:    if i % 2 == 0 { Permissions::RX } else { Permissions::R },
                    name:           format!(".sec{}", i),
                }
            })
            .collect();

        let module = Module {
            arch: Arch::X64,
            sections,
            address_space: RelativeAddressSpace::with_capacity(0x1000).into_absolute(base).unwrap(),
        };

        assert!(!module.probe_va(base - 1, Permissions::R));
        assert!(module.probe_va(base, Permissions::X));
        assert!(!module.probe_va(base + 0x2000, Permissions::X));
        assert!(module.probe_va(base + 0x2000, Permissions::R));
        assert!(!module.probe_va(base + 0x1500, Permissions::R));
        assert!(module.probe_va(base + 63 * 0x2000 + 0x7FF, Permissions::R));
        assert!(!module.probe_va(base + 64 * 0x2000, Permissions::R));

        assert!(module.is_in_image(base + 0x7FF));
        assert!(!module.is_in_image(base + 0x800));
        assert!(module.is_in_image(base + 63 * 0x2000 + 0x7FF));
        assert!(!module.is_in_image(base + 63 * 0x2000 + 0x800));
    }
}
