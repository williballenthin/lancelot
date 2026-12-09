use anyhow::Result;
use log::debug;

// because we use zydis data structures throughout our API
// make this dependency public.
// this way, our users can do `use lancelot::analysis::dis::zydis`
// and not have any version conflicts.
pub use zydis;

use crate::{
    arch::Arch,
    module::{Module, Permissions},
    VA,
};

/// a decoded instruction with all (explicit and implicit) operands.
pub type DecodedInstruction = zydis::Instruction<zydis::AllOperands>;
pub use zydis::ffi::{DecodedOperand, DecodedOperandKind};

/// decode a single instruction, including all its implicit operands.
pub fn decode(decoder: &zydis::Decoder, buf: &[u8]) -> zydis::Result<Option<DecodedInstruction>> {
    decoder.decode_first::<zydis::AllOperands>(buf)
}

pub fn get_disassembler(module: &Module) -> Result<zydis::Decoder> {
    let mut decoder = match module.arch {
        Arch::X64 => zydis::Decoder::new(zydis::MachineMode::LONG_64, zydis::StackWidth::_64)?,
        Arch::X32 => zydis::Decoder::new(zydis::MachineMode::LEGACY_32, zydis::StackWidth::_32)?,
    };

    // modes described here: https://github.com/zyantific/zydis/blob/5af06d64432aaa3f6af3cd3e120eefa061b790ab/include/Zydis/Decoder.h#L55
    //
    // performance, captured empirically:
    //  - minimal mode - 8.7M instructions/second
    //  - full mode    - 4.5M instructions/second
    decoder.enable_mode(zydis::DecoderMode::MINIMAL, false)?;

    decoder.enable_mode(zydis::DecoderMode::KNC, false)?;
    decoder.enable_mode(zydis::DecoderMode::MPX, false)?;
    decoder.enable_mode(zydis::DecoderMode::CET, false)?;
    decoder.enable_mode(zydis::DecoderMode::LZCNT, false)?;
    decoder.enable_mode(zydis::DecoderMode::TZCNT, false)?;
    decoder.enable_mode(zydis::DecoderMode::WBNOINVD, false)?;
    decoder.enable_mode(zydis::DecoderMode::CLDEMOTE, false)?;

    Ok(decoder)
}

pub fn linear_disassemble<'a>(
    decoder: &'a zydis::Decoder,
    buf: &'a [u8],
) -> impl Iterator<Item = (usize, zydis::Result<Option<DecodedInstruction>>)> + 'a {
    linear_disassemble_as::<zydis::AllOperands>(decoder, buf)
}

/// like `linear_disassemble`, but decode only the given operands.
/// decoding without operands (`zydis::NoOperands`) is approximately one third faster.
pub fn linear_disassemble_as<'a, O: zydis::Operands>(
    decoder: &'a zydis::Decoder,
    buf: &'a [u8],
) -> impl Iterator<Item = (usize, zydis::Result<Option<zydis::Instruction<O>>>)> + 'a {
    let mut offset = 0usize;
    let iter = std::iter::from_fn(move || {
        if offset >= buf.len() {
            return None;
        }

        let insn_offset = offset;
        let insn_buf = &buf[insn_offset..];
        let insn = decoder.decode_first::<O>(insn_buf);

        if let Ok(Some(insn)) = &insn {
            // see discussion of linear vs thorough disassemble in this module doc for
            // call_targets. thorough is 4x more expensive, with limited
            // results.

            // linear disassembly:
            offset += insn.length as usize;

            // thorough disassembly:
            // offset += 1;
        } else {
            offset += 1;
        }

        Some((insn_offset, insn))
    });

    Box::new(iter)
}

pub fn is_control_flow_instruction(insn: &DecodedInstruction) -> bool {
    use zydis::Mnemonic;

    matches!(
        insn.mnemonic,
        Mnemonic::CALL
            | Mnemonic::RET
            | Mnemonic::IRET
            | Mnemonic::IRETD
            | Mnemonic::IRETQ
            | Mnemonic::JMP
            | Mnemonic::JB
            | Mnemonic::JBE
            | Mnemonic::JCXZ
            | Mnemonic::JECXZ
            | Mnemonic::JKNZD
            | Mnemonic::JKZD
            | Mnemonic::JL
            | Mnemonic::JLE
            | Mnemonic::JNB
            | Mnemonic::JNBE
            | Mnemonic::JNL
            | Mnemonic::JNLE
            | Mnemonic::JNO
            | Mnemonic::JNP
            | Mnemonic::JNS
            | Mnemonic::JNZ
            | Mnemonic::JO
            | Mnemonic::JP
            | Mnemonic::JRCXZ
            | Mnemonic::JS
            | Mnemonic::JZ
    )
}

/// Does the given instruction have a fallthrough flow?
pub fn does_insn_fallthrough(insn: &DecodedInstruction) -> bool {
    match insn.mnemonic {
        zydis::Mnemonic::JMP => false,
        zydis::Mnemonic::RET => false,
        zydis::Mnemonic::IRET => false,
        zydis::Mnemonic::IRETD => false,
        zydis::Mnemonic::IRETQ => false,
        // we consider an INT3 (breakpoint) to not flow through.
        // we rely on this to deal with non-ret functions, as some
        // compilers may insert a CC byte following the call.
        //
        // really, we'd want to do a real non-ret analysis.
        // but thats still a TODO.
        //
        // see aadtb.dll:0x180001940 for an example.
        zydis::Mnemonic::INT3 => false,
        // an undefined instruction raises #UD (Intel SDM vol. 2B, "UD").
        // compilers end a path that can't go on with `ud2`,
        // such as `__builtin_trap` and after a Rust panic.
        zydis::Mnemonic::UD0 | zydis::Mnemonic::UD1 | zydis::Mnemonic::UD2 => false,
        zydis::Mnemonic::INT => {
            match &insn.operands()[0].kind {
                DecodedOperandKind::Imm(imm) => match imm.value {
                    // handled by nt!KiFastFailDispatch on Win8+
                    // see: https://doar-e.github.io/blog/2013/10/12/having-a-look-at-the-windows-userkernel-exceptions-dispatcher/
                    0x29 => false,

                    // handled by nt!KiRaiseAssertion
                    // see: http://www.osronline.com/article.cfm%5Earticle=474.htm
                    0x2C => false,

                    // probably indicates bad code,
                    // but this hasn't be thoroughly vetted yet.
                    _ => {
                        debug!("{:#x?}", insn);
                        true
                    }
                },
                _ => true,
            }
        }
        // TODO: call may not fallthrough if function is noret.
        // will need another pass to clean this up.
        zydis::Mnemonic::CALL => true,
        _ => true,
    }
}

pub fn get_operands(insn: &DecodedInstruction) -> impl Iterator<Item = &DecodedOperand> + '_ {
    insn.operands()
        .iter()
        // explicit operands are guaranteed to be first:
        // https://github.com/zyantific/zydis/blob/6a17c48576e1b016ce098c4bdbd001a1403b6a0a/include/Zydis/DecoderTypes.h#L1005-L1007
        .take_while(|op| op.visibility == zydis::OperandVisibility::EXPLICIT)
}

/// zydis supports implicit operands,
/// which we don't currently use in our analysis.
/// so, fetch the first explicit operand to an instruction.
pub fn get_first_operand(insn: &DecodedInstruction) -> Option<&DecodedOperand> {
    get_operands(insn).next()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    // if direct, the address of the destination.
    Direct(VA),
    // if indirect, the VA is the address of the pointer.
    // e.g. 0x401000 in call [0x401000]
    // this may very well be zero or other junk.
    // this value might be useful to lookup against:
    //   - imports
    //   - jump tables
    Indirect(VA),
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            Target::Direct(va) => write!(f, "Direct(0x{:x})", va),
            Target::Indirect(va) => write!(f, "Indirect(0x{:x})", va),
        }
    }
}

// for a memory operand, like `mov eax, [0x401000]`
// fetch the pointer, rather than the dest,
// so like `0x401000`.
//
// zydis computes the pointer for an absolute operand, like `call [0x401000]`,
// and for an RIP- or EIP-relative operand, like `call [rip+0x10]`,
// and cuts it to the address width of the instruction.
// other operands, like `call [eax+4]` or `jmp [0x401000+eax*4]`,
// can't be resolved without emulation.
pub fn get_memory_operand_ptr(va: VA, insn: &DecodedInstruction, op: &DecodedOperand) -> Result<Option<VA>> {
    if !matches!(op.kind, DecodedOperandKind::Mem(_)) {
        panic!("not a memory operand");
    }

    Ok(insn.calc_absolute_address(va, op).ok())
}

// for a memory operand, like `mov eax, [0x401000]`
// fetch what the pointer points to,
// which is *not* `0x401000` in this example.
#[allow(clippy::if_same_then_else)]
pub fn get_memory_operand_xref(
    module: &Module,
    va: VA,
    insn: &DecodedInstruction,
    op: &DecodedOperand,
) -> Result<Option<VA>> {
    if let Some(ptr) = get_memory_operand_ptr(va, insn, op)? {
        let dst = match module.read_va_at_va(ptr) {
            Ok(dst) => dst,
            Err(_) => return Ok(None),
        };

        // must be mapped
        if module.probe_va(dst, Permissions::RWX) {
            // this is the happy path!
            Ok(Some(dst))
        } else {
            // invalid address
            Ok(None)
        }
    } else {
        Ok(None)
    }
}

pub fn get_pointer_operand_xref(op: &DecodedOperand) -> Result<Option<VA>> {
    // ref: https://c9x.me/x86/html/file_module_x86_id_147.html
    //
    // > Far Jumps in Real-Address or Virtual-8086 Mode.
    // > When executing a far jump in real address or virtual-8086 mode,
    // > the processor jumps to the code segment and offset specified with the
    // > target operand. Here the target operand specifies an absolute far
    // > address either directly with a pointer (ptr16:16 or ptr16:32) or
    // > indirectly with a memory location (m16:16 or m16:32). With the
    // > pointer method, the segment and address of the called procedure is
    // > encoded in the instruction, using a 4-byte (16-bit operand size) or
    // > 6-byte (32-bit operand size) far address immediate.
    // TODO: do something intelligent with the segment.
    let ptr = match &op.kind {
        DecodedOperandKind::Ptr(ptr) => ptr,
        _ => panic!("not a pointer operand"),
    };
    Ok(Some(ptr.offset as u64))
}

/// the target of a relative branch, like `jmp $+5`.
///
/// outside of 64-bit mode, the instruction pointer has 32 bits (or 16, which zydis handles),
/// so the target wraps around at 4 GiB.
pub fn get_relative_target(va: VA, insn: &DecodedInstruction, op: &DecodedOperand) -> Option<VA> {
    let dst = insn.calc_absolute_address(va, op).ok()?;
    if insn.machine_mode == zydis::MachineMode::LONG_64 {
        Some(dst)
    } else {
        Some(dst & 0xFFFF_FFFF)
    }
}

/// the value of an absolute immediate operand, cut to the operand width of the instruction.
///
/// zydis sign-extends a signed immediate to 64 bits, so in 32-bit code
/// `push 0x80401000` has the immediate 0xFFFFFFFF80401000.
pub fn get_immediate_value(insn: &DecodedInstruction, imm: &zydis::ffi::ImmediateInfo) -> u64 {
    if (1..64).contains(&insn.operand_width) {
        imm.value & ((1u64 << insn.operand_width) - 1)
    } else {
        imm.value
    }
}

pub fn get_immediate_operand_xref(
    module: &Module,
    va: VA,
    insn: &DecodedInstruction,
    op: &DecodedOperand,
) -> Result<Option<VA>> {
    let imm = match &op.kind {
        DecodedOperandKind::Imm(imm) => imm,
        _ => panic!("not an immediate operand"),
    };

    let dst = if imm.is_relative {
        match get_relative_target(va, insn, op) {
            Some(dst) => dst,
            None => return Ok(None),
        }
    } else {
        get_immediate_value(insn, imm)
    };

    // must be mapped
    if module.probe_va(dst, Permissions::RWX) {
        Ok(Some(dst))
    } else {
        Ok(None)
    }
}

pub fn get_operand_xref(
    module: &Module,
    va: VA,
    insn: &DecodedInstruction,
    op: &DecodedOperand,
) -> Result<Option<Target>> {
    match &op.kind {
        // like: .text:0000000180001041 FF 15 D1 78 07 00      call    cs:__imp_RtlVirtualUnwind_0
        //           0x0000000000001041:                       call    [0x0000000000079980]
        DecodedOperandKind::Mem(_) => match get_memory_operand_ptr(va, insn, op) {
            Ok(Some(ptr)) => Ok(Some(Target::Indirect(ptr))),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        },

        // like: EA 33 D2 B9 60 80 40  jmp  far ptr 4080h:60B9D233h
        // "ptr": {
        //    "segment": 16512,
        //    "offset": 1622790707
        // },
        DecodedOperandKind::Ptr(_) => match get_pointer_operand_xref(op) {
            Ok(Some(ptr)) => Ok(Some(Target::Indirect(ptr))),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        },

        DecodedOperandKind::Imm(_) => match get_immediate_operand_xref(module, va, insn, op) {
            Ok(Some(va)) => Ok(Some(Target::Direct(va))),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        },

        // like: CALL [rax]
        // which cannot be resolved without emulation.
        DecodedOperandKind::Reg(_) => Ok(Some(Target::Indirect(0x0))),

        DecodedOperandKind::Unused => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use crate::{analysis::dis::*, rsrc::*, test::*};
    use std::ops::Not;

    #[test]
    fn test_get_memory_operand_ptr() {
        //```
        // .text:00000001800134D4 call    cs:KernelBaseGetGlobalData
        //```
        //
        // this should result in a call flow to IAT entry 0x1800773F0
        let buf = get_buf(Rsrc::K32);
        let pe = crate::loader::pe::PE::from_bytes(&buf).unwrap();

        let insn = read_insn(&pe.module, 0x1800134D4);
        let op = get_first_operand(&insn).unwrap();
        let xref = get_memory_operand_ptr(0x1800134D4, &insn, op).unwrap();

        assert!(xref.is_some());
        assert_eq!(xref.unwrap(), 0x1800773F0);
    }

    #[test]
    fn test_get_memory_operand_ptr_high_address() {
        // ff 15 00 10 40 80    call dword ptr [0x80401000]
        let module = load_shellcode32(b"\xFF\x15\x00\x10\x40\x80");
        let insn = read_insn(&module, 0x0);
        let op = get_first_operand(&insn).unwrap();
        let xref = get_memory_operand_ptr(0x0, &insn, op).unwrap();

        assert_eq!(xref, Some(0x80401000));
    }

    #[test]
    fn test_get_memory_operand_xref_simple() {
        // 0:  ff 25 06 00 00 00   +->  jmp    DWORD PTR ds:0x6
        // 6:  00 00 00 00         +--  dw     0x0
        let module = load_shellcode32(b"\xFF\x25\x06\x00\x00\x00\x00\x00\x00\x00");
        let insn = read_insn(&module, 0x0);
        let op = get_first_operand(&insn).unwrap();
        let xref = get_memory_operand_xref(&module, 0x0, &insn, op).unwrap();

        assert!(xref.is_some());
        assert_eq!(xref.unwrap(), 0x0);
    }

    #[test]
    fn test_get_memory_operand_xref_rip_relative() {
        // FF 15 00 00 00 00         CALL $+5
        // 00 00 00 00 00 00 00 00   dq 0x0
        let module = load_shellcode64(b"\xFF\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        let insn = read_insn(&module, 0x0);
        let op = get_first_operand(&insn).unwrap();
        let xref = get_memory_operand_xref(&module, 0x0, &insn, op).unwrap();

        assert!(xref.is_some());
        assert_eq!(xref.unwrap(), 0x0);
    }

    #[test]
    fn test_get_pointer_operand_xref() {
        // this is a far ptr jump from addr 0x0 to itmodule:
        // JMP FAR PTR 0:00000000
        // [ EA ] [ 00 00 00 00 ] [ 00 00 ]
        // opcode   ptr            segment
        let module = load_shellcode32(b"\xEA\x00\x00\x00\x00\x00\x00");
        let insn = read_insn(&module, 0x0);
        let op = get_first_operand(&insn).unwrap();
        let xref = get_pointer_operand_xref(op).unwrap();

        assert!(xref.is_some(), "has pointer operand xref");
        assert_eq!(xref.unwrap(), 0x0, "correct pointer operand xref");
    }

    #[test]
    fn test_get_immediate_operand_xref() {
        // this is a jump from addr 0x0 to itmodule:
        // JMP $+0;
        let module = load_shellcode32(b"\xEB\xFE");
        let insn = read_insn(&module, 0x0);
        let op = get_first_operand(&insn).unwrap();
        let xref = get_immediate_operand_xref(&module, 0x0, &insn, op).unwrap();

        assert!(xref.is_some(), "has immediate operand");
        assert_eq!(xref.unwrap(), 0x0, "correct immediate operand");

        // this is a jump from addr 0x0 to -1, which is unmapped
        // JMP $-1;
        let module = load_shellcode32(b"\xEB\xFD");
        let insn = read_insn(&module, 0x0);
        let op = get_first_operand(&insn).unwrap();
        let xref = get_immediate_operand_xref(&module, 0x0, &insn, op).unwrap();

        assert!(xref.is_some().not(), "does not have immediate operand");
    }

    #[test]
    fn test_get_immediate_operand_xref_high_address() {
        // 80401000: 68 00 10 40 80    push 0x80401000
        let module = load_shellcode_at(Arch::X32, b"\x68\x00\x10\x40\x80", 0x80401000);
        let insn = read_insn(&module, 0x80401000);
        let op = get_first_operand(&insn).unwrap();
        let xref = get_immediate_operand_xref(&module, 0x80401000, &insn, op).unwrap();

        assert_eq!(xref, Some(0x80401000));
    }

    #[test]
    fn test_get_immediate_operand_xref_relative_wraps() {
        // FFFFF000: e9 fb 0f 00 00    jmp 0x0
        let mut module = load_shellcode_at(Arch::X32, b"\xE9\xFB\x0F\x00\x00", 0xFFFFF000);
        module.sections.push(crate::module::Section {
            name:           "low".to_string(),
            permissions:    Permissions::RWX,
            physical_range: 0x0..0x0,
            virtual_range:  0x0..0x1000,
        });
        let insn = read_insn(&module, 0xFFFFF000);
        let op = get_first_operand(&insn).unwrap();
        let xref = get_immediate_operand_xref(&module, 0xFFFFF000, &insn, op).unwrap();

        assert_eq!(xref, Some(0x0));
    }

    #[test]
    fn test_format_insn() {
        use crate::analysis::dis::zydis;

        let buf = get_buf(Rsrc::K32);
        let pe = crate::loader::pe::PE::from_bytes(&buf).unwrap();

        struct UserData {
            names:                  std::collections::BTreeMap<VA, String>,
            orig_print_address_abs: Option<zydis::Hook>,
        }

        let mut formatter = zydis::Formatter::<UserData>::new_custom_userdata(zydis::FormatterStyle::INTEL);

        let mut userdata = UserData {
            names:                  Default::default(),
            orig_print_address_abs: None,
        };

        let orig = formatter
            .set_print_address_abs(Box::new(
                |formatter: &zydis::Formatter<UserData>,
                 buf: &mut zydis::ffi::FormatterBuffer,
                 ctx: &mut zydis::ffi::FormatterContext,
                 userdata: Option<&mut UserData>|
                 -> zydis::Result<()> {
                    // programming error: userdata must be provided.
                    // TODO: enforce via types.
                    let userdata = userdata.expect("no userdata");

                    let absolute_address = unsafe {
                        // safety: the insn and operands come from zydis, so we assume they contain
                        // valid data.
                        let insn: &zydis::ffi::DecodedInstruction = &*ctx.instruction;
                        let op: &zydis::ffi::DecodedOperand = &*ctx.operand;
                        insn.calc_absolute_address(ctx.runtime_address, op)
                            .expect("failed to calculate absolute address")
                    };

                    #[allow(clippy::needless_return)]
                    if let Some(name) = userdata.names.get(&absolute_address) {
                        // name is found in map, use that.
                        return buf.get_string()?.append(name);
                    } else {
                        // name is not found, use original formatter.

                        // programming error: the original hook must be recorded.
                        // TODO: enforce via types.
                        let orig = userdata.orig_print_address_abs.as_ref().expect("no original hook");

                        if let zydis::Hook::PrintAddressAbs(f) = orig {
                            // safety: the original hook was returned by zydis when installing
                            // ours, so it is a valid callback for this formatter.
                            let status = unsafe { f(formatter.raw() as *const _, buf as *mut _, ctx as *mut _) };
                            return status.as_result();
                        } else {
                            // I'm not sure how this could ever be the case, as zydis initializes the hook
                            // with a default. I suppose if you explicitly set
                            // the callback to NULL/None? Which we don't do here.
                            panic!("unexpected original hook");
                        }
                    }
                },
            ))
            .unwrap();
        userdata.orig_print_address_abs = Some(orig);

        // format a global address (KernelBaseGetGlobalData).
        //
        // call to KernelBaseGetGlobalData:
        // ```
        //     .text:00000001800134D0 48 83 EC 48        sub    rsp, 48h
        //     .text:00000001800134D4 FF 15 16 3F 06 00  call   cs:KernelBaseGetGlobalData  ; .idata:00000001800773F0
        //     .text:00000001800134DA 0F 10 50 40        movups xmm2, xmmword ptr [rax+40h]
        // ```
        userdata
            .names
            .insert(0x1800773F0, String::from("KernelBaseGetGlobalData"));
        let mut buffer = [0u8; 200];
        let mut buffer = zydis::OutputBuffer::new(&mut buffer[..]);
        let insn = read_insn(&pe.module, 0x1800134D4);
        formatter
            .format_ex(Some(0x1800134D4), &insn, &mut buffer, Some(&mut userdata))
            .unwrap();
        assert_eq!(buffer.as_str().unwrap(), "call [KernelBaseGetGlobalData]");

        // but fall-back to the original formatter if symbol is not present.
        //
        // call to BaseFormatObjectAttributes:
        // ```
        //     .text:000000018001995E 45 33 C0           xor  r8d, r8d
        //     .text:0000000180019961 FF 15 D1 D7 05 00  call cs:BaseFormatObjectAttributes_0  ; .idata:0000000180077138
        //     .text:0000000180019967 85 C0              test eax, eax
        // ```
        let mut buffer = [0u8; 200];
        let mut buffer = zydis::OutputBuffer::new(&mut buffer[..]);
        let insn = read_insn(&pe.module, 0x180019961);
        formatter
            .format_ex(Some(0x180019961), &insn, &mut buffer, Some(&mut userdata))
            .unwrap();
        assert_eq!(buffer.as_str().unwrap(), "call [0x0000000180077138]");
    }
}
