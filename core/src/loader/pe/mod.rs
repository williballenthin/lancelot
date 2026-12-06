#![allow(clippy::nonstandard_macro_braces)] // clippy bug, see https://github.com/rust-lang/rust-clippy/issues/7434

use anyhow::Result;
use log::debug;
use thiserror::Error;

pub mod imports;

use crate::{
    arch::Arch,
    aspace::{self, RelativeAddressSpace},
    module::{Module, Permissions, Section},
    util, RVA, VA,
};

#[derive(Error, Debug)]
pub enum PEError {
    #[error("format not supported: {0}")]
    FormatNotSupported(String),

    #[error("malformed PE file: {0}")]
    MalformedPEFile(String),
}

// ref: https://docs.microsoft.com/en-us/windows/win32/api/dbghelp/nf-dbghelp-imagedirectoryentrytodata#parameters
pub const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
pub const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
pub const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
pub const IMAGE_DIRECTORY_ENTRY_EXCEPTION: usize = 3;
pub const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
pub const IMAGE_DIRECTORY_ENTRY_DEBUG: usize = 6;
pub const IMAGE_DIRECTORY_ENTRY_ARCHITECTURE: usize = 7;
pub const IMAGE_DIRECTORY_ENTRY_GLOBALPTR: usize = 8;
pub const IMAGE_DIRECTORY_ENTRY_TLS: usize = 9;
pub const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG: usize = 10;
pub const IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT: usize = 11;
pub const IMAGE_DIRECTORY_ENTRY_IAT: usize = 12;
pub const IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT: usize = 13;
pub const IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR: usize = 14;
pub const IMAGE_DIRECTORY_MAX: usize = IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR;

pub struct DataDirectory {
    pub address: VA,
    pub size:    RVA,
}

/// A parsed and loaded PE file.
/// The `buf` field contains the raw data.
/// The `module` field contains an address space as the PE would be loaded.
pub struct PE {
    pub buf:             Vec<u8>,
    pub module:          Module,
    /// Shortcut to Goblin's PE optional header structure.
    ///
    /// Access other PE fields via `PE.pe()`.
    /// Can't inline many of them here due to circular lifetimes referencing
    /// `buf`.
    pub optional_header: Option<goblin::pe::optional_header::OptionalHeader>,
}

impl PE {
    pub fn from_bytes(buf: &[u8]) -> Result<PE> {
        load_pe(buf)
    }

    pub fn executable_sections<'b>(&'b self) -> Box<dyn Iterator<Item = &'b Section> + 'b> {
        Box::new(
            self.module
                .sections
                .iter()
                .filter(|section| section.permissions.intersects(Permissions::X)),
        )
    }

    pub fn pe(&self) -> Result<goblin::pe::PE<'_>> {
        get_pe(&self.buf)
    }

    pub fn get_data_directory(&self, data_directory: usize) -> Result<Option<DataDirectory>> {
        assert!(data_directory <= IMAGE_DIRECTORY_MAX);

        let opt_header = match self.optional_header {
            Some(opt_header) => opt_header,
            _ => return Ok(None),
        };

        match opt_header.data_directories.data_directories[data_directory] {
            Some((_, directory)) => Ok(Some(DataDirectory {
                address: self.module.address_space.base_address + directory.virtual_address as VA,
                size:    directory.size as RVA,
            })),
            _ => Ok(None),
        }
    }
}

fn get_pe(buf: &[u8]) -> Result<goblin::pe::PE<'_>> {
    // use permissive parsing so that goblin accepts unusual files that the
    // Windows loader tolerates, such as tiny.exe with its collapsed header
    // (PE header overlapping the DOS header). in strict mode (the default),
    // goblin 0.9.3+ rejects these.
    // lancelot reads only the headers, sections and exports from goblin,
    // so do not let goblin parse imports, resources or certificates.
    // goblin 0.10 has the switch for TLS data but does not read it.
    let mut opts = goblin::pe::options::ParseOptions::default()
        .with_parse_mode(goblin::pe::options::ParseMode::Permissive)
        .with_parse_imports(false)
        .with_parse_resources(false)
        .with_parse_tls_data(false);
    opts.parse_attribute_certificates = false;
    let pe = match goblin::pe::PE::parse_with_opts(buf, &opts) {
        Ok(pe) => pe,
        Err(e) => {
            // goblin failed to parse the PE file
            // so we won't be able to do any analysis.
            //
            // the alternative here would be to write our own PE parser,
            // which is not very attractive...
            return Err(PEError::MalformedPEFile(e.to_string()).into());
        }
    };

    if pe.clr_data.is_some_and(|clr| clr.is_valid()) {
        return Err(PEError::FormatNotSupported(".NET assembly".to_string()).into());
    }
    Ok(pe)
}

#[allow(clippy::unnecessary_wraps)]
fn load_pe_header(buf: &[u8], pe: &goblin::pe::PE, base_address: VA) -> Result<Section> {
    let hdr_raw_size = match pe.header.optional_header {
        Some(opt) => opt.windows_fields.size_of_headers,
        // assumption: header is at most 0x200 bytes.
        _ => 0x200,
    };

    //   on disk:
    //
    // ```
    //   +---------------------------------+
    //   |   header        |  sections...  |
    //   +---------------------------------+
    //   .                  \
    //   .  in memory:       \
    //   .                    \
    //   +-----------------+---+        +-------------
    //   |   header        |   |        |  sections...
    //   +-----------------+---+        +-------------
    //                     ^   ^
    //                     |   +--- virtual size
    //                     |        aligned to 0x200
    //                     +-- raw size
    //                         no alignment
    // ```

    let hdr_raw_size = std::cmp::min(hdr_raw_size as usize, buf.len());
    let hdr_virt_size = util::align(hdr_raw_size as u64, 0x200);

    Ok(Section {
        physical_range: std::ops::Range {
            start: 0x0,
            end:   hdr_raw_size as u64,
        },
        virtual_range:  std::ops::Range {
            start: base_address,
            end:   base_address + hdr_virt_size,
        },
        permissions:    Permissions::R,
        name:           "header".to_string(),
    })
}

/// The section can be executed as code.
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// The section can be read.
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;

/// The section can be written to.
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const PAGE_SIZE: u64 = 0x1000;

/// The loader rejects an image base less than this distance below 2^64, so
/// that code can add an RVA, a size or an offset in the image to the image
/// base with `+`. The image ends less than 2^34 above the image base, and a
/// 32-bit RVA plus a 32-bit size is less than 2^33.
const MAX_IMAGE_EXTENT: u64 = 1 << 35;

#[allow(clippy::unnecessary_wraps)]
fn load_pe_section(
    base_address: VA,
    section_alignment: u64,
    file_alignment: u64,
    section: &goblin::pe::section_table::SectionTable,
    file_size: u64,
) -> Result<Section> {
    let section_name = String::from_utf8_lossy(&section.name[..]).into_owned();

    let trimmed_name = section_name.trim_end_matches('\u{0}').trim_end();

    let name = trimmed_name
        .split_once('\u{0}')
        .map(|(name, _)| name)
        .unwrap_or_else(|| trimmed_name)
        .to_string();

    // when VirtualSize is zero, the Windows loader maps SizeOfRawData bytes
    // instead, see: https://github.com/mandiant/flare-floss/issues/1345
    let virtual_size = match section.virtual_size {
        0 => section.size_of_raw_data as u64,
        virtual_size => virtual_size as u64,
    };
    let virtual_size = util::align(virtual_size, section_alignment);

    let mut perms = Permissions::empty();
    if section.characteristics & IMAGE_SCN_MEM_READ > 0 {
        perms.insert(Permissions::R);
    }
    if section.characteristics & IMAGE_SCN_MEM_WRITE > 0 {
        perms.insert(Permissions::W);
    }
    if section.characteristics & IMAGE_SCN_MEM_EXECUTE > 0 {
        perms.insert(Permissions::X);
    }

    // like pefile: round VirtualAddress down to the SectionAlignment, or to the
    // FileAlignment when the SectionAlignment is below the page size.
    let alignment = if section_alignment < 0x1000 {
        file_alignment
    } else {
        section_alignment
    };
    let virtual_address = match alignment {
        0 => section.virtual_address as u64,
        alignment => section.virtual_address as u64 / alignment * alignment,
    };

    debug!("pe: section: {} at {:#x}", name, base_address + virtual_address);

    // like pefile: round PointerToRawData down to a sector boundary, unless the
    // image has a SectionAlignment below the page size.
    let pointer_to_raw_data = if section_alignment < 0x1000 {
        section.pointer_to_raw_data as u64
    } else {
        section.pointer_to_raw_data as u64 & !0x1FF
    };

    Ok(Section {
        physical_range: std::ops::Range {
            start: pointer_to_raw_data.min(file_size),
            // widen to u64 *before* adding: a malformed PE can specify a
            // `size_of_raw_data` (e.g. 0xFFFFFFFF) that overflows the u32 sum,
            // yielding `end < start` and later panicking when used to slice
            // the input buffer. see flare-floss#1346.
            end:   (pointer_to_raw_data + section.size_of_raw_data as u64).min(file_size),
        },
        virtual_range: std::ops::Range {
            start: base_address + virtual_address,
            end:   base_address + virtual_address + virtual_size,
        },
        permissions: perms,
        name,
    })
}

// lots of further detail here: https://github.com/corkami/docs/blob/master/PE/PE.md
fn load_pe(buf: &[u8]) -> Result<PE> {
    let pe = get_pe(buf)?;

    let arch = match pe.is_64 {
        false => Arch::X32,
        true => Arch::X64,
    };
    debug!("pe: arch: {:?}", arch);

    let (base_address, section_alignment, file_alignment) = match pe.header.optional_header {
        Some(opt) => (
            opt.windows_fields.image_base,
            opt.windows_fields.section_alignment as u64,
            opt.windows_fields.file_alignment as u64,
        ),
        _ => {
            debug!("pe: base address: using default: 0x40:000");
            (0x40_0000, PAGE_SIZE, PAGE_SIZE)
        }
    };
    debug!("pe: base address: {:#x}", base_address);

    if base_address.checked_add(MAX_IMAGE_EXTENT).is_none() {
        return Err(PEError::MalformedPEFile(format!("ImageBase {base_address:#x} is too high")).into());
    }

    if section_alignment == 0 {
        return Err(PEError::MalformedPEFile("SectionAlignment is 0".to_string()).into());
    }

    let file_size = buf.len() as u64;
    let mut sections = vec![load_pe_header(buf, &pe, base_address)?];
    for section in pe.sections.iter() {
        sections.push(load_pe_section(
            base_address,
            section_alignment,
            file_alignment,
            section,
            file_size,
        )?);
    }

    let max_address = sections.iter().map(|sec| sec.virtual_range.end).max().unwrap();
    let max_page_address = util::align(max_address, PAGE_SIZE) - base_address;
    debug!("pe: address space: capacity: {:#x}", max_page_address);

    let mut address_space = RelativeAddressSpace::with_capacity(max_page_address);

    for section in sections.iter() {
        let pbuf = &buf[section.physical_range.start as usize..section.physical_range.end as usize];
        let psize = pbuf.len();

        // the section range contains VAs,
        // while we're writing to the RelativeAddressSpace.
        // so shift down by `base_address`.
        let vstart = section.virtual_range.start;
        let rstart = vstart - base_address;
        if aspace::page_offset(rstart) != 0 {
            // see discussion in #66
            // Microsoft says its ok to have non-page aligned sections in memory.
            // but this would require a lot of work to support here.
            // so... we bail.
            return Err(PEError::FormatNotSupported("non-page aligned section".to_string()).into());
        }

        let vsize = util::align(
            section.virtual_range.end - section.virtual_range.start,
            section_alignment,
        );
        let vend = vstart + vsize;
        let mut vbuf = vec![0u8; vsize as usize];

        // the number of raw bytes copied is clamped to min(physical, virtual) size, so
        // a virtual region larger than the physical data is zero-padded and a
        // larger physical range is truncated.
        if vsize as usize >= psize {
            // vsize > psize, so there will be NULL bytes padding the physical data.
            let dest = &mut vbuf[0..psize];
            dest.copy_from_slice(pbuf);
        } else {
            // psize > vsize, but vsize wins, so we only read a subset of physical data.
            let src = &pbuf[0..vsize as usize];
            vbuf.copy_from_slice(src);
        }

        address_space.map.writezx(rstart, &vbuf)?;

        // We are tempted to use the PE section's pointer_to_relocations and
        // number_of_relocations but these don't apply to PE files (but they do
        // apply to COFF files). Instead, we have to parse the base relocation
        // table, found in the .reloc section.
        {}

        debug!(
            "pe: address space: mapped {:#x} - {:#x} {:?}",
            vstart, vend, section.permissions
        );
    }

    let module = Module {
        arch,
        sections,
        address_space: address_space.into_absolute(base_address)?,
    };

    debug!("pe: loaded");
    Ok(PE {
        buf: buf.to_vec(),
        module,
        optional_header: pe.header.optional_header,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::identity_op)]

    use anyhow::Result;

    use crate::{aspace::AddressSpace, rsrc::*};

    #[test]
    fn base_address() -> Result<()> {
        let buf = get_buf(Rsrc::K32);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        assert_eq!(0x1_8000_0000, pe.module.address_space.base_address);

        Ok(())
    }

    #[test]
    fn mz_header() -> Result<()> {
        let buf = get_buf(Rsrc::K32);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        // relative read
        assert_eq!(0x4d, pe.module.address_space.relative.read_u8(0x0)?);
        assert_eq!(0x5a, pe.module.address_space.relative.read_u8(0x1)?);

        // absolute read
        assert_eq!(0x4d, pe.module.address_space.read_u8(0x1_8000_0000 + 0x0)?);
        assert_eq!(0x5a, pe.module.address_space.read_u8(0x1_8000_0000 + 0x1)?);

        Ok(())
    }

    #[test]
    fn k32() -> Result<()> {
        let buf = get_buf(Rsrc::K32);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        assert_eq!(0x4d, pe.module.address_space.relative.read_u8(0x0)?);
        assert_eq!(0x5a, pe.module.address_space.relative.read_u8(0x1)?);

        Ok(())
    }

    /// tiny.exe is a handmade, minimal PE with a collapsed header:
    /// its `e_lfanew` is 0x4, so the PE header overlaps the DOS header.
    /// the Windows loader accepts such files.
    ///
    /// goblin rejects the overlapping headers in its default strict parse
    /// mode (since 0.9.3), so we rely on `ParseMode::Permissive` in `get_pe`
    /// for this file to load. this test guards that behavior.
    #[test]
    fn tiny() -> Result<()> {
        let buf = get_buf(Rsrc::TINY);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        assert_eq!(0x4d, pe.module.address_space.relative.read_u8(0x0)?);
        assert_eq!(0x5a, pe.module.address_space.relative.read_u8(0x1)?);

        Ok(())
    }

    #[test]
    fn nop() -> Result<()> {
        let buf = get_buf(Rsrc::NOP);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        assert_eq!(0x4d, pe.module.address_space.relative.read_u8(0x0)?);
        assert_eq!(0x5a, pe.module.address_space.relative.read_u8(0x1)?);

        Ok(())
    }

    #[test]
    fn section_alignment_zero() -> Result<()> {
        let mut buf = get_buf(Rsrc::NOP);
        assert_eq!(&buf[0x110..0x114], &[0x00, 0x10, 0x00, 0x00]);
        buf[0x111] = 0x00;

        let err = crate::loader::pe::PE::from_bytes(&buf).err().unwrap();
        assert!(err.to_string().contains("SectionAlignment"), "{err}");

        Ok(())
    }

    #[test]
    fn section_alignment_one() -> Result<()> {
        let mut buf = get_buf(Rsrc::NOP);
        assert_eq!(&buf[0x110..0x114], &[0x00, 0x10, 0x00, 0x00]);
        buf[0x110] = 0x01;
        buf[0x111] = 0x00;

        let pe = crate::loader::pe::PE::from_bytes(&buf)?;
        assert_eq!(0x4d, pe.module.address_space.relative.read_u8(0x0)?);

        Ok(())
    }

    #[test]
    fn mimi() -> Result<()> {
        let buf = get_buf(Rsrc::MIMI);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        assert_eq!(0x4d, pe.module.address_space.relative.read_u8(0x0)?);
        assert_eq!(0x5a, pe.module.address_space.relative.read_u8(0x1)?);

        Ok(())
    }

    /// A section whose `size_of_raw_data` overflows `pointer_to_raw_data +
    /// size_of_raw_data` (e.g. `0xFFFFFFFF`) must not cause the loader to
    /// panic. See flare-floss#1346.
    #[test]
    fn overflowing_section_size() -> Result<()> {
        let mut buf = get_buf(Rsrc::NOP);

        // locate the section table and clobber the first section's
        // `size_of_raw_data` field with 0xFFFFFFFF, which overflows when
        // added to `pointer_to_raw_data`.
        let e_lfanew = u32::from_le_bytes(buf[0x3c..0x40].try_into().unwrap()) as usize;
        let size_of_optional_header =
            u16::from_le_bytes(buf[e_lfanew + 4 + 16..e_lfanew + 4 + 18].try_into().unwrap()) as usize;
        let section_table = e_lfanew + 4 + 20 + size_of_optional_header;
        // within a section header, `size_of_raw_data` is at offset 16.
        let size_of_raw_data = section_table + 16;
        buf[size_of_raw_data..size_of_raw_data + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        // must not panic (previously: "slice index starts at N but ends at N-1").
        let _ = crate::loader::pe::PE::from_bytes(&buf)?;

        Ok(())
    }

    // this demonstrates that the PE will be loaded and sections padded out to their
    // virtual range.
    #[test]
    fn read_each_section() -> Result<()> {
        let buf = get_buf(Rsrc::K32);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        for section in pe.module.sections.iter() {
            let start = section.virtual_range.start;
            let size = section.virtual_range.end - section.virtual_range.start;
            pe.module
                .address_space
                .read_bytes(start, size as usize)
                .unwrap_or_else(|_| panic!("read section {} {:#x} {:#x}", section.name, start, size));
        }

        Ok(())
    }

    #[test]
    fn is_in_image() -> Result<()> {
        let buf = get_buf(Rsrc::CPP1);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        // .textbss: executable, no raw data.
        assert!(!pe.module.is_in_image(0x1_4000_1000));
        assert!(!pe.module.is_in_image(0x1_4001_0FFF));

        // .rdata: raw data 0x8400..0xB600 at 0x140019000..0x14001C200,
        // then zero padding up to the virtual end 0x14001D000.
        assert!(pe.module.is_in_image(0x1_4001_9000));
        assert!(pe.module.is_in_image(0x1_4001_C1FF));
        assert!(!pe.module.is_in_image(0x1_4001_C200));
        assert!(!pe.module.is_in_image(0x1_4001_CFFF));

        Ok(())
    }

    #[test]
    fn section_raw_data_past_end_of_file() -> Result<()> {
        // VirtualSize and SizeOfRawData of .reloc, the last section of k32.
        // its raw data starts at file offset 0xAC000, and the file has 0xAFEF8 bytes.
        let mut buf = get_buf(Rsrc::K32);
        assert_eq!(buf.len(), 0xAFEF8);
        assert_eq!(&buf[0x2C0..0x2C4], &0x24Cu32.to_le_bytes());
        assert_eq!(&buf[0x2C8..0x2CC], &0x400u32.to_le_bytes());
        buf[0x2C0..0x2C4].copy_from_slice(&0x10000u32.to_le_bytes());
        buf[0x2C8..0x2CC].copy_from_slice(&0x10000u32.to_le_bytes());

        let pe = crate::loader::pe::PE::from_bytes(&buf)?;
        let reloc = 0x1_800B_1000;
        assert!(pe.module.is_in_image(reloc + 0x3EF7));
        assert!(!pe.module.is_in_image(reloc + 0x3EF8));
        assert_eq!(pe.module.address_space.read_u8(reloc + 0x3EF8)?, 0);

        Ok(())
    }

    #[test]
    fn section_mapping_ends_at_page_boundary() -> Result<()> {
        // the image of nop.exe ends at 0x40A000.
        let buf = get_buf(Rsrc::NOP);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;
        assert!(pe.module.address_space.read_u8(0x409FFF).is_ok());
        assert!(pe.module.address_space.read_u8(0x40A000).is_err());

        // swap the section headers of .text (file offset 0x1D0) and .rdata (0x1F8),
        // so that .rdata is mapped before .text, the section below it.
        let mut buf = get_buf(Rsrc::NOP);
        assert_eq!(&buf[0x1D0..0x1D5], b".text");
        assert_eq!(&buf[0x1F8..0x1FE], b".rdata");
        let (text, rdata) = buf[0x1D0..0x220].split_at_mut(0x28);
        text.swap_with_slice(rdata);

        let swapped = crate::loader::pe::PE::from_bytes(&buf)?;
        assert_eq!(
            swapped.module.address_space.read_bytes(0x406000, 0x1000)?,
            pe.module.address_space.read_bytes(0x406000, 0x1000)?
        );

        Ok(())
    }

    #[test]
    fn section_raw_data_pointer_not_sector_aligned() -> Result<()> {
        // PointerToRawData of .text, the first section of nop.exe.
        let mut buf = get_buf(Rsrc::NOP);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        assert_eq!(&buf[0x1E4..0x1E8], &0x1000u32.to_le_bytes());
        buf[0x1E4..0x1E8].copy_from_slice(&0x11FFu32.to_le_bytes());

        let unaligned = crate::loader::pe::PE::from_bytes(&buf)?;
        assert_eq!(
            unaligned.module.address_space.read_bytes(0x401000, 0x5000)?,
            pe.module.address_space.read_bytes(0x401000, 0x5000)?
        );

        Ok(())
    }

    #[test]
    fn section_virtual_address_not_aligned() -> Result<()> {
        // VirtualAddress of .data, the third section of nop.exe.
        let mut buf = get_buf(Rsrc::NOP);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        assert_eq!(&buf[0x22C..0x230], &0x8000u32.to_le_bytes());
        buf[0x22C..0x230].copy_from_slice(&0x8200u32.to_le_bytes());

        let unaligned = crate::loader::pe::PE::from_bytes(&buf)?;
        assert_eq!(
            unaligned.module.address_space.read_bytes(0x408000, 0x2000)?,
            pe.module.address_space.read_bytes(0x408000, 0x2000)?
        );

        Ok(())
    }

    #[test]
    fn clr_directory_without_clr_metadata() -> Result<()> {
        // the CLR runtime header data directory of nop.exe: empty.
        // point it into .text, which has no CLR metadata.
        let mut buf = get_buf(Rsrc::NOP);
        assert_eq!(&buf[0x1C0..0x1C8], &[0u8; 8]);
        buf[0x1C0..0x1C4].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[0x1C4..0x1C8].copy_from_slice(&0x48u32.to_le_bytes());

        crate::loader::pe::PE::from_bytes(&buf)?;

        Ok(())
    }

    #[test]
    fn image_base_too_high() -> Result<()> {
        // the ImageBase of k32 is at file offset 0x118.
        let mut buf = get_buf(Rsrc::K32);
        assert_eq!(&buf[0x118..0x120], &0x1_8000_0000u64.to_le_bytes());
        buf[0x118..0x120].copy_from_slice(&0xFFFF_FFFF_FFFF_F000u64.to_le_bytes());

        assert!(crate::loader::pe::PE::from_bytes(&buf).is_err());

        Ok(())
    }

    #[test]
    fn kernel_image_base() -> Result<()> {
        let mut buf = get_buf(Rsrc::K32);
        assert_eq!(&buf[0x118..0x120], &0x1_8000_0000u64.to_le_bytes());
        buf[0x118..0x120].copy_from_slice(&0xFFFF_F800_0000_0000u64.to_le_bytes());

        let pe = crate::loader::pe::PE::from_bytes(&buf)?;
        assert_eq!(0x5a, pe.module.address_space.read_u8(0xFFFF_F800_0000_0001)?);

        Ok(())
    }
}
