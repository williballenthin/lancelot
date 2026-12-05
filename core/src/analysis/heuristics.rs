use std::{
    collections::{BTreeSet, VecDeque},
    ops::Not,
};

use crate::{
    analysis::{
        cfg::{
            flow::{self, Flow},
            read_insn_with_cache, read_insn_with_cache_as, CachingPageReader,
        },
        dis,
        dis::{zydis::Decoder, DecodedInstruction, Target},
    },
    aspace::AddressSpace,
    module::{Module, Permissions},
    VA,
};

#[derive(Clone, Copy, Debug)]
enum MnemonicDescriptor {
    /// value is not present, such as beyond the bounds of the section or basic
    /// block.
    _NONE   = 1,
    PUSH    = 2,
    POP     = 3,
    MOV     = 4,
    LEA     = 5,
    CALL    = 6,
    RET     = 7,
    COMPARE = 8,
    JMP     = 9,
    CJMP    = 10,
    /// add, sub, xor, mul, div, etc.
    ARITH   = 11,
    OTHER   = 12,
}

#[derive(Debug)]
struct CodeFeatures {
    // when disassembling the first basic block,
    // do we encounter an invalid instruction?
    has_invalid_instruction: bool,

    // when disassembling the first basic block,
    // do we encounter the instruction representated by
    // 00 00: add    BYTE PTR [eax],al?
    has_zero_instruction: bool,

    // when disassembling the first basic block,
    // do we encounter an instruction in the "OTHER" category,
    // that isn't otherwise common (see `is_common_instruction`)?
    has_uncommon_instruction: bool,
}

fn extract_mnemonic_feature(mnemonic: zydis::Mnemonic) -> MnemonicDescriptor {
    match mnemonic {
        zydis::Mnemonic::PUSH => MnemonicDescriptor::PUSH,
        zydis::Mnemonic::POP => MnemonicDescriptor::POP,

        zydis::Mnemonic::MOV => MnemonicDescriptor::MOV,
        zydis::Mnemonic::LEA => MnemonicDescriptor::LEA,

        zydis::Mnemonic::CALL => MnemonicDescriptor::CALL,
        zydis::Mnemonic::RET | zydis::Mnemonic::IRET | zydis::Mnemonic::IRETD | zydis::Mnemonic::IRETQ => {
            MnemonicDescriptor::RET
        }

        zydis::Mnemonic::CMP => MnemonicDescriptor::COMPARE,
        zydis::Mnemonic::TEST => MnemonicDescriptor::COMPARE,

        zydis::Mnemonic::JMP => MnemonicDescriptor::JMP,

        zydis::Mnemonic::JB
        | zydis::Mnemonic::JBE
        | zydis::Mnemonic::JCXZ
        | zydis::Mnemonic::JECXZ
        | zydis::Mnemonic::JKNZD
        | zydis::Mnemonic::JKZD
        | zydis::Mnemonic::JL
        | zydis::Mnemonic::JLE
        | zydis::Mnemonic::JNB
        | zydis::Mnemonic::JNBE
        | zydis::Mnemonic::JNL
        | zydis::Mnemonic::JNLE
        | zydis::Mnemonic::JNO
        | zydis::Mnemonic::JNP
        | zydis::Mnemonic::JNS
        | zydis::Mnemonic::JNZ
        | zydis::Mnemonic::JO
        | zydis::Mnemonic::JP
        | zydis::Mnemonic::JRCXZ
        | zydis::Mnemonic::JS
        | zydis::Mnemonic::JZ => MnemonicDescriptor::CJMP,

        zydis::Mnemonic::CMOVB
        | zydis::Mnemonic::CMOVBE
        | zydis::Mnemonic::CMOVL
        | zydis::Mnemonic::CMOVLE
        | zydis::Mnemonic::CMOVNB
        | zydis::Mnemonic::CMOVNBE
        | zydis::Mnemonic::CMOVNL
        | zydis::Mnemonic::CMOVNLE
        | zydis::Mnemonic::CMOVNO
        | zydis::Mnemonic::CMOVNP
        | zydis::Mnemonic::CMOVNS
        | zydis::Mnemonic::CMOVNZ
        | zydis::Mnemonic::CMOVO
        | zydis::Mnemonic::CMOVP
        | zydis::Mnemonic::CMOVS
        | zydis::Mnemonic::CMOVZ => MnemonicDescriptor::CJMP,

        zydis::Mnemonic::ADD
        | zydis::Mnemonic::SUB
        | zydis::Mnemonic::XOR
        | zydis::Mnemonic::MUL
        | zydis::Mnemonic::DIV
        | zydis::Mnemonic::IMUL
        | zydis::Mnemonic::IDIV
        | zydis::Mnemonic::INC
        | zydis::Mnemonic::DEC
        | zydis::Mnemonic::NEG
        | zydis::Mnemonic::NOT
        | zydis::Mnemonic::AND
        | zydis::Mnemonic::OR
        | zydis::Mnemonic::SHL
        | zydis::Mnemonic::SHR
        | zydis::Mnemonic::SAR
        | zydis::Mnemonic::ROL
        | zydis::Mnemonic::ROR
        | zydis::Mnemonic::RCL
        | zydis::Mnemonic::RCR => MnemonicDescriptor::ARITH,

        _ => MnemonicDescriptor::OTHER,
    }
}

/// Is this an instruction that compilers often emit,
/// though it's not in the classes of `extract_mnemonic_feature`?
/// Such as zero and sign extension, `setcc`, `sbb`, alignment `nop`s,
/// inline `memset` and `memcpy` (`rep stos`, `rep movs`), and vector and x87 instructions.
///
/// These are rare at the start of data decoded as code,
/// unlike `adc`, `xchg`, `in`/`out`, `pushad`, flag operations, `loop`, and `lods`.
/// In tests on capa-testfiles, each of these was at least five times more common
/// in the first basic block of real functions than of data.
fn is_common_instruction(mnemonic: zydis::Mnemonic, category: zydis::InstructionCategory) -> bool {
    use zydis::{InstructionCategory as C, Mnemonic as M};

    match category {
        C::NOP
        | C::WIDENOP
        | C::SETCC
        | C::CONVERT
        | C::SEMAPHORE
        | C::BITBYTE
        | C::SHIFT
        | C::BMI1
        | C::BMI2
        | C::PREFETCH => true,

        // vector instructions.
        C::SSE
        | C::AVX
        | C::AVX2
        | C::AVX2GATHER
        | C::AVX512
        | C::LOGICAL
        | C::LOGICAL_FP
        | C::BLEND
        | C::BROADCAST
        | C::STTNI
        | C::VFMA
        | C::AES
        | C::VAES
        | C::PCLMULQDQ
        | C::VPCLMULQDQ
        | C::SHA => true,

        C::X87_ALU => true,

        // like movzx, movsx, movsxd, and vector moves, but not xchg.
        C::DATAXFER => mnemonic != M::XCHG,

        // inline memset and memcpy, but not lods, scas, and cmps.
        C::STRINGOP => matches!(
            mnemonic,
            M::STOSB | M::STOSW | M::STOSD | M::STOSQ | M::MOVSB | M::MOVSW | M::MOVSD | M::MOVSQ
        ),

        // like `neg eax; sbb eax, eax`, but not adc.
        C::BINARY => mnemonic == M::SBB,

        _ => mnemonic == M::LEAVE,
    }
}

fn extract_code_features(decoder: &Decoder, buf: &[u8]) -> CodeFeatures {
    assert!(buf.len() >= 256);

    let mut has_invalid_instruction = false;
    let mut has_zero_instruction = false;
    let mut has_uncommon_instruction = false;
    // only the mnemonics matter here, so decode without operands, which is faster.
    for (offset, insn) in dis::linear_disassemble_as::<zydis::NoOperands>(decoder, buf) {
        if let (Some(0x0), Some(0x0)) = (buf.get(offset), buf.get(offset + 1)) {
            has_zero_instruction = true;
        }

        if let Ok(Some(insn)) = insn {
            let mnem = extract_mnemonic_feature(insn.mnemonic);

            if matches!(mnem, MnemonicDescriptor::OTHER) && !is_common_instruction(insn.mnemonic, insn.meta.category) {
                has_uncommon_instruction = true;
            }

            if matches!(
                mnem,
                MnemonicDescriptor::JMP | MnemonicDescriptor::CJMP | MnemonicDescriptor::RET
            ) {
                // end of basic block
                break;
            };
        } else {
            if offset < 256 - 0x10 {
                has_invalid_instruction = true;
            } else {
                // once we get close to the end of the data buffer,
                // its reasonable that we might fail to decode a truncated
                // instruction.
            }

            break;
        }
    }

    CodeFeatures {
        has_invalid_instruction,
        has_zero_instruction,
        has_uncommon_instruction,
    }
}

pub fn is_pointer(module: &Module, va: VA) -> bool {
    match module.read_va_at_va(va) {
        Ok(dst) => module.probe_va(dst, Permissions::R),
        Err(_) => false,
    }
}

// the given address contains a pointer, as does the previous or next address.
pub fn is_pointer_table(module: &Module, va: VA) -> bool {
    let psize = module.arch.pointer_size();
    is_pointer(module, va)
        && (is_pointer(module, va + psize as u64)
            || va
                .checked_sub(psize as u64)
                .is_some_and(|prev| is_pointer(module, prev)))
}

/// Is this an instruction that compilers don't emit in user-mode code,
/// but that shows up often when decoding data as code?
/// For example, the ASCII letters `l` through `o` decode as `insb`, `insd`, `outsb`, and `outsd`,
/// and `b` and `c` decode as `bound` and `arpl`.
fn is_unlikely_instruction(insn: &DecodedInstruction) -> bool {
    use zydis::{Mnemonic::*, Register};

    match insn.mnemonic {
        // pop into a segment register
        POP => matches!(
            insn.operands().first().map(|op| &op.kind),
            Some(dis::DecodedOperandKind::Reg(Register::ES | Register::SS | Register::DS))
        ),
        mnemonic => is_unlikely_mnemonic(mnemonic),
    }
}

/// like `is_unlikely_instruction`, for the instructions that we can recognize without their operands.
fn is_unlikely_mnemonic(mnemonic: zydis::Mnemonic) -> bool {
    use zydis::Mnemonic::*;

    matches!(
        mnemonic,
        AAA | AAS
            | AAD
            | AAM
            | DAA
            | DAS
            | SALC
            | ARPL
            | BOUND
            | INTO
            | LES
            | LDS
            | INSB
            | INSW
            | INSD
            | OUTSB
            | OUTSW
            | OUTSD
    )
}

/// The most padding bytes that can come before a table aligned to 16 bytes.
const MAX_ALIGNMENT_PADDING: u64 = 15;

/// Is there a pointer table at the given address, possibly after some alignment padding?
fn is_padded_pointer_table(module: &Module, va: VA) -> bool {
    let padding = (0..MAX_ALIGNMENT_PADDING)
        .take_while(|&i| matches!(module.address_space.read_u8(va + i), Ok(0x90 | 0xCC)))
        .count() as u64;
    is_pointer_table(module, va + padding)
}

/// Is this a call or (conditional) jump? That is, a control flow instruction with a target operand.
fn is_branch(insn: &DecodedInstruction) -> bool {
    dis::is_control_flow_instruction(insn)
        && !matches!(
            insn.mnemonic,
            zydis::Mnemonic::RET | zydis::Mnemonic::IRET | zydis::Mnemonic::IRETD | zydis::Mnemonic::IRETQ
        )
}

/// The number of instructions to decode when checking the flow from a candidate function start.
const FLOW_CHECK_INSTRUCTION_COUNT: usize = 64;

/// Does the code reachable from the given address within its function
/// (fallthroughs and jumps, but not calls) decode cleanly,
/// up to FLOW_CHECK_INSTRUCTION_COUNT instructions?
///
/// Data decoded as code soon reaches an invalid instruction,
/// an instruction that compilers don't emit,
/// or a branch to somewhere that isn't code.
/// The first basic block alone often looks fine, so we look further.
fn has_clean_flow(module: &Module, decoder: &Decoder, va: VA) -> bool {
    let mut reader: CachingPageReader = Default::default();
    let mut seen: BTreeSet<VA> = Default::default();
    let mut queue: VecDeque<VA> = Default::default();
    queue.push_back(va);

    while let Some(va) = queue.pop_front() {
        if !seen.insert(va) {
            continue;
        }

        if seen.len() > FLOW_CHECK_INSTRUCTION_COUNT {
            return true;
        }

        // decode without operands first, which is faster.
        // most instructions only fall through, and only the others need their operands.
        let Ok(Some(insn)) =
            read_insn_with_cache_as::<zydis::NoOperands>(&mut reader, &module.address_space, va, decoder)
        else {
            return false;
        };

        if !flow::needs_operands(insn.mnemonic) && insn.mnemonic != zydis::Mnemonic::POP {
            if is_unlikely_mnemonic(insn.mnemonic) {
                return false;
            }
            queue.push_front(va + insn.length as u64);
            continue;
        }

        let Ok(Some(insn)) = read_insn_with_cache(&mut reader, &module.address_space, va, decoder) else {
            return false;
        };

        if is_unlikely_instruction(&insn) {
            return false;
        }

        if is_branch(&insn) {
            if let Some(op) = dis::get_first_operand(&insn) {
                match dis::get_operand_xref(module, va, &insn, op) {
                    Ok(Some(Target::Direct(target))) if !flow::is_valid_target(module, target) => return false,
                    // a relative branch outside of the module.
                    Ok(None) if matches!(op.kind, dis::DecodedOperandKind::Imm(_)) => return false,
                    _ => {}
                }
            }
        }

        let Ok(flows) = flow::get_insn_flow(module, va, &insn) else {
            return false;
        };
        for flow in flows.iter() {
            match flow {
                Flow::Fallthrough(target)
                    if insn.mnemonic == zydis::Mnemonic::CALL && is_padded_pointer_table(module, *target) =>
                {
                    // the call doesn't return, and a jump table follows it.
                    // we don't know about noret functions yet.
                }
                Flow::Fallthrough(target) => queue.push_front(*target),
                Flow::ConditionalJump(target) => queue.push_back(*target),
                Flow::UnconditionalJump(Target::Direct(target)) => queue.push_back(*target),
                // calls are checked when the callee is considered,
                // and we can't follow indirect flows.
                Flow::Call(_) | Flow::UnconditionalJump(Target::Indirect(_)) => {}
            }
        }
    }

    true
}

fn is_text(c: u8) -> bool {
    (0x20..0x7F).contains(&c) || matches!(c, b'\t' | b'\n' | b'\r')
}

/// Does the buffer start with a UTF-16LE string of at least 4 characters?
/// Like `45 00 52 00 52 00 4F 00` ("ERRO"), which decodes as `inc ebp; add [edx+0x0], dl; ...`.
fn is_utf16_string(buf: &[u8]) -> bool {
    buf.len() >= 8 && buf[..8].chunks(2).all(|c| is_text(c[0]) && c[1] == 0)
}

/// Does the buffer start with an ASCII string:
/// at least 8 printable characters and a NULL, or at least 16 printable characters?
///
/// shorter runs are common in code, such as `6A 2C 68 ...` (`push 0x2C; push offset ...`).
fn is_ascii_string(buf: &[u8]) -> bool {
    let n = buf.iter().take_while(|&&c| (0x20..0x7F).contains(&c)).count();
    n >= 16 || (n >= 8 && buf.get(n) == Some(&0))
}

/// Does the buffer start with two RVAs into the module,
/// such as the import name table or an export table?
fn is_rva_table(module: &Module, buf: &[u8]) -> bool {
    let image_size = module
        .sections
        .iter()
        .map(|section| section.virtual_range.end)
        .max()
        .unwrap_or(0)
        - module.address_space.base_address;

    buf.len() >= 8
        && buf[..8].chunks(4).all(|c| {
            let rva = u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64;
            (0x1000..image_size).contains(&rva)
        })
}

pub fn is_probably_code(module: &Module, decoder: &Decoder, va: VA) -> bool {
    if module.probe_va(va, Permissions::X).not() {
        // this is not code because its not executable.
        return false;
    }

    if module.is_in_image(va).not() {
        // this is not code, because its not found in the module image.
        // such as the RWX section that UPX unpacks into.
        return false;
    }

    // we could ensure the target is not being written to,
    // by inspecting the mnemonic and operand index,
    // although with W^X, we don't expect it to be both executable and writable.

    if is_pointer_table(module, va) {
        // this is a pointer table, not code.
        return false;
    }

    if let Ok(buf) = module.address_space.read_bytes(va, 256) {
        if is_utf16_string(&buf) || is_ascii_string(&buf) || is_rva_table(module, &buf) {
            // this is a string or a table, not code.
            // they often decode as a valid first basic block.
            return false;
        }

        let features = extract_code_features(decoder, &buf);

        if features.has_invalid_instruction {
            return false;
        }

        if features.has_zero_instruction {
            return false;
        }

        if features.has_uncommon_instruction {
            return false;
        }

        if !has_clean_flow(module, decoder, va) {
            return false;
        }

        true
    } else {
        // is there something else we could do here?
        // i think the scenario is: the region is right at the end of the section/file,
        // so there aren't 256 bytes to read.
        false
    }
}

#[cfg(test)]
mod tests {
    use crate::{analysis::dis, test::*};

    fn is_probably_code64(code: &[u8]) -> bool {
        // pad with int3, because the checks read 256 bytes.
        let mut buf = code.to_vec();
        buf.resize(0x200, 0xCC);
        let module = load_shellcode64(&buf);
        let decoder = dis::get_disassembler(&module).unwrap();
        super::is_probably_code(&module, &decoder, 0x0)
    }

    #[test]
    fn common_instruction() {
        // like the start of kernel32.dll!0x18001096c (x64):
        //
        //   0:  48 89 5c 24 08          mov    QWORD PTR [rsp+0x8],rbx
        //   5:  57                      push   rdi
        //   6:  0f b7 da                movzx  ebx,dx
        //   9:  85 db                   test   ebx,ebx
        //   b:  0f 94 c0                sete   al
        //   e:  5f                      pop    rdi
        //   f:  c3                      ret
        assert!(is_probably_code64(&[
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x0F, 0xB7, 0xDA, 0x85, 0xDB, 0x0F, 0x94, 0xC0, 0x5F, 0xC3
        ]));
    }

    #[test]
    fn uncommon_instruction() {
        //   0:  57                      push   rdi
        //   1:  13 c1                   adc    eax,ecx
        //   3:  5f                      pop    rdi
        //   4:  c3                      ret
        assert!(!is_probably_code64(&[0x57, 0x13, 0xC1, 0x5F, 0xC3]));
    }

    #[test]
    fn int3_run_before_pointer_table() -> anyhow::Result<()> {
        // mimikatz.exe_ has a jump table at 0x402017 (file offset 0x1417) after the code of its function.
        let mut buf = crate::rsrc::get_buf(crate::rsrc::Rsrc::MIMI);
        assert_eq!(&buf[0x1417..0x141B], &0x401fdbu32.to_le_bytes());
        buf[0x1407..0x1417].fill(0xCC);
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        assert!(super::is_padded_pointer_table(&pe.module, 0x402017 - 15));
        assert!(!super::is_padded_pointer_table(&pe.module, 0x402017 - 16));

        Ok(())
    }

    #[test]
    fn pointer_at_address_0() -> anyhow::Result<()> {
        // set the ImageBase of k32 (file offset 0x118) to 0
        // and the RVA of .text (file offset 0x1fc) to 0,
        // then put a pointer to .rdata (RVA 0x76000) at the start of .text (file offset 0x400).
        let mut buf = crate::rsrc::get_buf(crate::rsrc::Rsrc::K32);
        assert_eq!(&buf[0x118..0x120], &0x1_8000_0000u64.to_le_bytes());
        assert_eq!(&buf[0x1fc..0x200], &0x1000u32.to_le_bytes());
        assert_eq!(&buf[0x400..0x410], &[0xCC; 0x10]);
        buf[0x118..0x120].copy_from_slice(&0u64.to_le_bytes());
        buf[0x1fc..0x200].copy_from_slice(&0u32.to_le_bytes());
        buf[0x400..0x408].copy_from_slice(&0x76000u64.to_le_bytes());
        let pe = crate::loader::pe::PE::from_bytes(&buf)?;

        assert!(super::is_pointer(&pe.module, 0x0));
        assert!(!super::is_pointer_table(&pe.module, 0x0));

        Ok(())
    }
}
