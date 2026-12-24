#![allow(clippy::upper_case_acronyms)]

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufWriter, Read, Write},
    ops::Not,
};

use anyhow::Result;
use log::{debug, error, warn};
use rayon::prelude::*;
use serde::Serialize;

use lancelot::{
    analysis::dis::{self, get_first_operand, get_operand_xref},
    aspace::AddressSpace,
    module::Permissions,
    util,
    workspace::{
        config::{empty, Configuration},
        workspace_from_bytes,
    },
    RVA, VA,
};

struct Features {
    strings: BTreeSet<String>,
    numbers: BTreeSet<u64>,
    apis:    BTreeSet<String>,
}

fn is_jump(insn: &dis::DecodedInstruction) -> bool {
    matches!(
        insn.mnemonic,
        dis::zydis::Mnemonic::JB
            | dis::zydis::Mnemonic::JBE
            | dis::zydis::Mnemonic::JCXZ
            | dis::zydis::Mnemonic::JECXZ
            | dis::zydis::Mnemonic::JKNZD
            | dis::zydis::Mnemonic::JKZD
            | dis::zydis::Mnemonic::JL
            | dis::zydis::Mnemonic::JLE
            | dis::zydis::Mnemonic::JMP
            | dis::zydis::Mnemonic::JNB
            | dis::zydis::Mnemonic::JNBE
            | dis::zydis::Mnemonic::JNL
            | dis::zydis::Mnemonic::JNLE
            | dis::zydis::Mnemonic::JNO
            | dis::zydis::Mnemonic::JNP
            | dis::zydis::Mnemonic::JNS
            | dis::zydis::Mnemonic::JNZ
            | dis::zydis::Mnemonic::JO
            | dis::zydis::Mnemonic::JP
            | dis::zydis::Mnemonic::JRCXZ
            | dis::zydis::Mnemonic::JS
            | dis::zydis::Mnemonic::JZ
    )
}

/// Is the address a candidate for string data?
///
/// The address must be in bytes from the file, not in uninitialized data or in the
/// UNDEF section where the COFF loader puts extern symbols. The address must not be a
/// decoded instruction, because prologues such as `push rbx; push rsi; push rdi` are
/// printable ASCII. Executable sections can contain strings, for example in Delphi programs.
fn is_string_candidate(ws: &dyn lancelot::workspace::Workspace, va: VA) -> bool {
    ws.module().probe_va(va, Permissions::R)
        && ws.module().is_in_image(va)
        && ws.cfg().insns.insns_by_address.contains_key(&va).not()
}

fn extract_insn_features(
    ws: &dyn lancelot::workspace::Workspace,
    insn: &dis::DecodedInstruction,
    va: VA,
    strings_only: bool,
) -> Result<Features> {
    let mut strings: BTreeSet<String> = Default::default();
    let mut numbers: BTreeSet<u64> = Default::default();
    let mut apis: BTreeSet<String> = Default::default();

    // numbers
    if !strings_only {
        for op in dis::get_operands(insn) {
            if is_jump(insn) {
                continue;
            }

            if matches!(insn.mnemonic, dis::zydis::Mnemonic::CALL) {
                continue;
            }

            let n = match &op.kind {
                dis::DecodedOperandKind::Imm(imm) => imm.value,
                // maybe also consider: dis::DecodedOperandKind::Mem(mem) => {
                _ => continue,
            };

            if ws.module().probe_va(n, Permissions::R) {
                // this is a valid address, so assume its not a constant.
                continue;
            }

            let op0 = get_first_operand(insn).expect("no operands");

            if matches!(insn.mnemonic, dis::zydis::Mnemonic::ADD)
                && matches!(
                    op0.kind,
                    dis::DecodedOperandKind::Reg(dis::zydis::Register::RSP | dis::zydis::Register::ESP)
                )
            {
                // skip function epilog.
                // skip things like:
                //
                //     .text:00401140                 call    sub_407E2B
                //     .text:00401145                 add     esp, 0Ch
                continue;
            }

            if matches!(insn.mnemonic, dis::zydis::Mnemonic::SUB)
                && matches!(
                    op0.kind,
                    dis::DecodedOperandKind::Reg(dis::zydis::Register::RSP | dis::zydis::Register::ESP)
                )
            {
                // skip function prolog.
                continue;
            }

            if n < 0x100 {
                // skip small numbers
                continue;
            }

            if n == 0xFFFFFFFF {
                // skip -1i32
                continue;
            }

            if n < 0x001_0000 && n % 0x1000 == 0 {
                // skip small page aligned numbers
                continue;
            }

            if n > u64::MAX - 0x1000 {
                // skip small negative numbers
                continue;
            }

            numbers.insert(n);
        }
    }

    // strings
    {
        for op in dis::get_operands(insn) {
            if is_jump(insn) {
                continue;
            }

            if matches!(insn.mnemonic, dis::zydis::Mnemonic::CALL) {
                continue;
            }

            let x = match get_operand_xref(ws.module(), va, insn, op) {
                Err(_) => continue,
                Ok(None) => continue,
                Ok(Some(dis::Target::Indirect(ptr))) => ptr,
                Ok(Some(dis::Target::Direct(va))) => va,
            };

            if is_string_candidate(ws, x).not() {
                continue;
            }

            if let Ok(s) = ws.module().address_space.read_ascii(x, 4) {
                strings.insert(s);
            } else {
                // try to dereference at the address and read a string from there.
                // only follow one level of indirection.
                let Ok(ptr) = ws.module().read_va_at_va(x) else {
                    continue;
                };

                if is_string_candidate(ws, ptr).not() {
                    continue;
                }

                if let Ok(s) = ws.module().address_space.read_ascii(ptr, 4) {
                    strings.insert(s);
                }
            }
        }
    }

    // APIs
    if !strings_only {
        // JMP for tail calls
        if matches!(insn.mnemonic, dis::zydis::Mnemonic::CALL | dis::zydis::Mnemonic::JMP) {
            for op in dis::get_operands(insn).take(1) {
                let x = match get_operand_xref(ws.module(), va, insn, op) {
                    Err(_) => continue,
                    Ok(None) => continue,
                    Ok(Some(dis::Target::Indirect(ptr))) => ptr,
                    Ok(Some(dis::Target::Direct(va))) => va,
                };

                if let Some(import) = ws.analysis().imports.get(&x) {
                    if let lancelot::analysis::pe::ImportedSymbol::Name(name) = &import.symbol {
                        let name = format!("{}!{}", import.dll, name);
                        apis.insert(name);
                    }
                }

                if let Some(extern_) = ws.analysis().externs.get(&x) {
                    if extern_.starts_with("__imp_") {
                        // unlinked object files may refer to subsequently linked/imported symbols
                        // via the prefix `__imp_`.
                        apis.insert(extern_.replace("__imp_", ""));
                    } else {
                        apis.insert(extern_.clone());
                    }
                }

                // local function with a name, such as recovered via symbols or FLIRT
                if ws.analysis().functions.contains_key(&x) {
                    if let Some(name) = ws.analysis().names.names_by_address.get(&x) {
                        if name.starts_with("sub_") {
                            // skip auto-generated names.
                            // hacky, but works for now.
                            continue;
                        }

                        apis.insert(name.clone());
                    }
                }
            }
        }
    }

    Ok(Features { strings, numbers, apis })
}

fn extract_function_features(
    ws: &dyn lancelot::workspace::Workspace,
    decoder: &dis::zydis::Decoder,
    va: VA,
    strings_only: bool,
) -> Result<Features> {
    let mut strings: BTreeSet<String> = Default::default();
    let mut numbers: BTreeSet<u64> = Default::default();
    let mut apis: BTreeSet<String> = Default::default();

    let mut blocks = ws.cfg().get_reachable_blocks(va).collect::<Vec<_>>();
    blocks.sort_unstable_by_key(|&bb| bb.address);

    for bb in blocks.into_iter() {
        // need to over-read the bb buffer, to account for the final instructions.
        let buf = ws
            .module()
            .address_space
            .read_bytes(bb.address, bb.length as usize + 0x10)?;

        for (offset, insn) in dis::linear_disassemble(decoder, &buf) {
            // because we over-read the bb buffer,
            // discard the instructions found after it.
            if offset >= bb.length as usize {
                break;
            }

            if let Ok(Some(insn)) = insn {
                let va = bb.address + offset as RVA;

                let ifeatures = extract_insn_features(ws, &insn, va, strings_only)?;

                strings.extend(ifeatures.strings);
                numbers.extend(ifeatures.numbers);
                apis.extend(ifeatures.apis);
            }
        }
    }

    Ok(Features { strings, numbers, apis })
}

struct FunctionDescriptor {
    name:    String,
    #[allow(dead_code)]
    address: VA,

    features: Features,
}

type FunctionsFeatures = BTreeMap<VA, FunctionDescriptor>;

fn extract_workspace_features(
    ws: &dyn lancelot::workspace::Workspace,
    strings_only: bool,
) -> Result<FunctionsFeatures> {
    let decoder = dis::get_disassembler(ws.module())?;
    let descriptors = ws
        .analysis()
        .functions
        .iter()
        .filter_map(|(&va, md)| {
            if md.flags.intersects(lancelot::workspace::FunctionFlags::THUNK) {
                return None;
            }

            let name = ws.analysis().names.names_by_address.get(&va)?;

            let Ok(features) = extract_function_features(ws, &decoder, va, strings_only) else {
                return None;
            };

            Some((
                va,
                FunctionDescriptor {
                    name: name.to_string(),
                    address: va,
                    features,
                },
            ))
        })
        .collect::<BTreeMap<VA, FunctionDescriptor>>();

    Ok(descriptors)
}

#[cfg(test)]
fn extract_buf_features(config: Box<dyn Configuration>, buf: &[u8]) -> Result<FunctionsFeatures> {
    extract_buf_features_with_options(config, buf, false)
}

fn extract_buf_features_with_options(
    config: Box<dyn Configuration>,
    buf: &[u8],
    strings_only: bool,
) -> Result<FunctionsFeatures> {
    let ws = workspace_from_bytes(config, buf)?;
    extract_workspace_features(&*ws, strings_only)
}

struct BuildSettings {
    triplet:  String,
    compiler: String,
    library:  String,
    version:  String,
    profile:  String,
}

#[derive(Serialize)]
struct FeatureRow<'a> {
    triplet:  &'a str,
    compiler: &'a str,
    library:  &'a str,
    version:  &'a str,
    profile:  &'a str,
    path:     &'a str,
    function: &'a str,
    #[serde(rename = "type")]
    kind:     &'a str,
    value:    &'a str,
}

fn write_feature_row<W: Write>(
    writer: &mut W,
    build: &BuildSettings,
    path: &str,
    function: &str,
    kind: &str,
    value: &str,
) -> Result<()> {
    let row = FeatureRow {
        triplet: &build.triplet,
        compiler: &build.compiler,
        library: &build.library,
        version: &build.version,
        profile: &build.profile,
        path,
        function,
        kind,
        value,
    };
    serde_json::to_writer(&mut *writer, &row)?;
    writer.write_all(b"\n")?;
    Ok(())
}

fn output_functions_features<W: Write>(
    build: &BuildSettings,
    path: &str,
    features: &FunctionsFeatures,
    writer: &mut W,
) -> Result<()> {
    for desc in features.values() {
        for v in desc.features.numbers.iter() {
            let formatted = format!("0x{:08x}", v);
            write_feature_row(writer, build, path, &desc.name, "number", &formatted)?;
        }

        for v in desc.features.apis.iter() {
            write_feature_row(writer, build, path, &desc.name, "api", v)?;
        }

        for v in desc.features.strings.iter() {
            write_feature_row(writer, build, path, &desc.name, "string", v)?;
        }
    }

    Ok(())
}

fn _main() -> Result<()> {
    better_panic::install();

    let matches = lancelot_bin::cli::add_common_args(clap::Command::new("jh"))
        .author("Willi Ballenthin <william.ballenthin@mandiant.com>")
        .about("extract interesting features from functions")
        .arg(
            clap::Arg::new("strings-only")
                .long("strings-only")
                .action(clap::ArgAction::SetTrue)
                .help("only extract and emit string features"),
        )
        .arg(clap::Arg::new("triplet").required(true).index(1))
        .arg(clap::Arg::new("compiler").required(true).index(2))
        .arg(clap::Arg::new("library").required(true).index(3))
        .arg(clap::Arg::new("version").required(true).index(4))
        .arg(clap::Arg::new("profile").required(true).index(5))
        .arg(
            clap::Arg::new("input")
                .required(true)
                .index(6)
                .help("path to file to analyze"),
        )
        .get_matches();

    // ignore warnings like: workspace: unknown file format: magic: 00 00
    lancelot_bin::cli::configure_logging(&matches, &["lancelot::workspace"]);

    let strings_only = matches.get_flag("strings-only");
    let build = BuildSettings {
        triplet:  matches.get_one::<String>("triplet").unwrap().to_string(),
        compiler: matches.get_one::<String>("compiler").unwrap().to_string(),
        library:  matches.get_one::<String>("library").unwrap().to_string(),
        version:  matches.get_one::<String>("version").unwrap().to_string(),
        profile:  matches.get_one::<String>("profile").unwrap().to_string(),
    };

    let filename = matches.get_one::<String>("input").unwrap();

    let buf = util::read_file(filename)?;

    let stdout = std::io::stdout();
    let mut writer = BufWriter::new(stdout.lock());

    if buf.starts_with(b"MZ") || buf.starts_with(&[0x64, 0x86]) {
        // PE or COFF

        let features = extract_buf_features_with_options(empty(), &buf, strings_only)?;

        output_functions_features(&build, "/", &features, &mut writer)?;
    } else if buf.starts_with(b"!<arch>\n") {
        // archive file

        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        let mut ar = ar::Archive::new(buf.as_slice());
        while let Some(entry_result) = ar.next_entry() {
            let mut entry = match entry_result {
                Ok(entry) => entry,
                Err(e) => {
                    warn!("failed to read archive entry: {:?}", e);
                    continue;
                }
            };

            let Ok(path) = String::from_utf8(entry.header().identifier().to_vec()) else {
                continue;
            };

            // fix paths to use forward slashes
            let path = path.replace('\\', "/");
            debug!("ar: path: {}", path);

            let mut sbuf = Vec::with_capacity(entry.header().size() as usize);
            entry.read_to_end(&mut sbuf)?;
            entries.push((path, sbuf));
        }

        // Analyze archive members in parallel while preserving archive order for output.
        let results: Vec<(String, Option<FunctionsFeatures>)> = entries
            .into_par_iter()
            .map(|(path, sbuf)| {
                let features = match extract_buf_features_with_options(empty(), &sbuf, strings_only) {
                    Ok(features) => Some(features),
                    Err(e) => {
                        // MS may embed some files with COFF magic/machine == 00 00
                        // such as in libcmt.lib.
                        // object::coff doesn't parse these, so we skip them.
                        debug!("failed to extract features: {}: {}", path, e);
                        None
                    }
                };
                (path, features)
            })
            .collect();

        for (path, features) in results {
            if let Some(features) = features {
                output_functions_features(&build, &path, &features, &mut writer)?;
            }
        }
    } else {
        return Err(anyhow::anyhow!("unrecognized file format"));
    }

    writer.flush()?;
    Ok(())
}

fn main() {
    if let Err(e) = _main() {
        #[cfg(debug_assertions)]
        error!("{:?}", e);
        #[cfg(not(debug_assertions))]
        error!("{:}", e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use log::debug;
    use std::path::PathBuf;

    use super::*;

    /// Fetch the file system path of the given resource.
    fn get_path(name: &str) -> String {
        let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        d.push("..");
        d.push("core");
        d.push("resources");
        d.push("test");
        d.push(name);
        println!("{}", String::from(d.to_str().unwrap()));
        String::from(d.to_str().unwrap())
    }

    /// Fetch the contents of the given resource.
    pub fn get_buf(name: &str) -> Vec<u8> {
        lancelot::util::read_file(&get_path(name)).unwrap()
    }

    fn ar_first_entry(buf: &[u8]) -> Result<Vec<u8>> {
        let mut ar = ar::Archive::new(buf);
        loop {
            let mut entry = ar.next_entry().unwrap().unwrap();

            let path = String::from_utf8(entry.header().identifier().to_vec()).unwrap();
            let path = path.replace('\\', "/");
            debug!("ar: path: {}", path);

            let mut sbuf = Vec::with_capacity(entry.header().size() as usize);
            entry.read_to_end(&mut sbuf)?;

            if &sbuf[..2] == b"\x00\x00" {
                continue;
            }
            return Ok(sbuf);
        }
    }

    fn ar_entry(buf: &[u8], suffix: &str) -> Result<Vec<u8>> {
        let mut ar = ar::Archive::new(buf);
        while let Some(entry) = ar.next_entry() {
            let mut entry = entry?;
            let path = String::from_utf8(entry.header().identifier().to_vec())?.replace('\\', "/");
            if path.ends_with(suffix) {
                let mut sbuf = Vec::with_capacity(entry.header().size() as usize);
                entry.read_to_end(&mut sbuf)?;
                return Ok(sbuf);
            }
        }
        Err(anyhow::anyhow!("archive entry not found: {}", suffix))
    }

    fn get_function_strings(buf: &[u8], function: &str) -> Result<BTreeSet<String>> {
        let features = extract_buf_features(lancelot::workspace::config::empty(), buf)?;
        let desc = features
            .into_values()
            .find(|desc| desc.name == function)
            .ok_or_else(|| anyhow::anyhow!("function not found: {}", function))?;
        Ok(desc.features.strings)
    }

    #[test]
    fn strings_skip_code() -> Result<()> {
        // these functions take the address of functions that start with x64 prologues,
        // like `push r15; push r14; ...`, whose opcodes are printable ASCII: `AWAVAUATUWVSH`.
        let buf = get_buf("cryptopp-oaep.obj");

        assert_eq!(
            get_function_strings(&buf, "_ZNK8CryptoPP9OAEP_Base5UnpadEPKhyPhRKNS_14NameValuePairsE")?,
            BTreeSet::from(["EncodingParameters".to_string()])
        );
        assert_eq!(
            get_function_strings(&buf, "_ZN8CryptoPP18HashTransformation15CalculateDigestEPhPKhy")?,
            BTreeSet::new()
        );

        Ok(())
    }

    #[test]
    fn strings_skip_externs() -> Result<()> {
        // the COFF loader places extern symbols in the synthetic UNDEF section at 0x20242000,
        // and fills each slot with its own address, so the slot at 0x2024207C contains `7C 20 24 20`: `| $ `.
        let buf = get_buf("libcpmt.lib");
        let buf = ar_entry(&buf, "/cerr.obj")?;

        assert_eq!(get_function_strings(&buf, "??Bid@locale@std@@QAEIXZ")?, BTreeSet::new());

        Ok(())
    }

    #[test]
    fn coff_from_libcpmt() -> Result<()> {
        let buf = get_buf("libcpmt.lib");
        let config = lancelot::workspace::config::empty();
        let buf = ar_first_entry(buf.as_slice())?;
        let ws = workspace_from_bytes(config, &buf)?;

        assert_eq!(
            ws.analysis().names.addresses_by_name.first_key_value().unwrap().0,
            &"___std_init_once_begin_initialize_clr@16"
        );

        assert_eq!(
            ws.analysis().names.addresses_by_name["___std_init_once_begin_initialize_clr@16"],
            0x20000000
        );

        Ok(())
    }

    // duplicated from core/src/test.rs
    pub fn _init_logging() {
        let log_level = log::LevelFilter::Debug;
        fern::Dispatch::new()
            .format(move |out, message, record| {
                out.finish(format_args!(
                    "{} [{:5}] {} {}",
                    chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                    record.level(),
                    if log_level == log::LevelFilter::Trace {
                        record.target()
                    } else {
                        ""
                    },
                    message
                ))
            })
            .level(log_level)
            .chain(std::io::stderr())
            .filter(|metadata| !metadata.target().starts_with("goblin::pe"))
            .apply()
            .expect("failed to configure logging");
    }

    #[test]
    fn coff_from_libcmt() -> Result<()> {
        // libcmt.lib contains objects with Machine/magic == 00 00
        // that we'll want to skip gracefully.

        let buf = get_buf("libcmt.lib");
        let config = lancelot::workspace::config::empty();
        let buf = ar_first_entry(buf.as_slice())?;
        let ws = workspace_from_bytes(config, &buf)?;

        assert_eq!(
            ws.analysis().names.addresses_by_name.first_key_value().unwrap().0,
            &".data"
        );

        assert_eq!(ws.analysis().names.addresses_by_name[".data"], 0x20001000);

        Ok(())
    }

    #[test]
    fn coff_from_mfcm140() -> Result<()> {
        // MFCM140.lib contains objects with an unknown Symbol type
        // issue #182
        //init_logging();

        let buf = get_buf("MFCM140.lib");
        let config = lancelot::workspace::config::empty();
        let buf = ar_first_entry(buf.as_slice())?;
        let ws = workspace_from_bytes(config, &buf)?;

        assert_eq!(
            ws.analysis().names.addresses_by_name.first_key_value().unwrap().0,
            &".CRTMP$XCY"
        );

        assert_eq!(ws.analysis().names.addresses_by_name[".CRTMP$XCY"], 0x20016000);

        Ok(())
    }

    fn test_build_settings() -> BuildSettings {
        BuildSettings {
            triplet:  "x64-windows-static".to_string(),
            compiler: "msvc143".to_string(),
            library:  "poco".to_string(),
            version:  "1.14.1#2".to_string(),
            profile:  "release".to_string(),
        }
    }

    #[test]
    fn output_functions_features_jsonl() -> Result<()> {
        let build = test_build_settings();

        let mut features: FunctionsFeatures = BTreeMap::new();
        features.insert(
            0x401000,
            FunctionDescriptor {
                name:     "fn1".to_string(),
                address:  0x401000,
                features: Features {
                    numbers: BTreeSet::from([0x1234]),
                    apis:    BTreeSet::from(["kernel32!CreateFileW".to_string()]),
                    strings: BTreeSet::from(["hello, world\"".to_string()]),
                },
            },
        );

        let mut buf: Vec<u8> = Vec::new();
        output_functions_features(&build, "path/to/obj.cpp.obj", &features, &mut buf)?;
        let output = String::from_utf8(buf)?;
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 3);

        let number: serde_json::Value = serde_json::from_str(lines[0])?;
        assert_eq!(number["type"], "number");
        assert_eq!(number["value"], "0x00001234");
        assert_eq!(number["function"], "fn1");
        assert_eq!(number["path"], "path/to/obj.cpp.obj");
        assert_eq!(number["triplet"], "x64-windows-static");

        let api: serde_json::Value = serde_json::from_str(lines[1])?;
        assert_eq!(api["type"], "api");
        assert_eq!(api["value"], "kernel32!CreateFileW");

        let string: serde_json::Value = serde_json::from_str(lines[2])?;
        assert_eq!(string["type"], "string");
        assert_eq!(string["value"], "hello, world\"");

        Ok(())
    }

    #[test]
    fn output_functions_features_jsonl_escapes_special_characters() -> Result<()> {
        let build = test_build_settings();

        let mut features: FunctionsFeatures = BTreeMap::new();
        features.insert(
            0x401000,
            FunctionDescriptor {
                name:     "?fn@Namespace@@YA?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ"
                    .to_string(),
                address:  0x401000,
                features: Features {
                    numbers: BTreeSet::new(),
                    apis:    BTreeSet::new(),
                    strings: BTreeSet::from(["%<>{}|\\^\"!*'()$".to_string(), "line\nbreak".to_string()]),
                },
            },
        );

        let mut buf: Vec<u8> = Vec::new();
        output_functions_features(
            &build,
            "Foundation/CMakeFiles/Foundation.dir/src/URI.cpp.obj",
            &features,
            &mut buf,
        )?;
        let output = String::from_utf8(buf)?;
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);

        // Each line must be valid JSON and round-trip the original value.
        let first: serde_json::Value = serde_json::from_str(lines[0])?;
        assert_eq!(first["value"].as_str().unwrap(), "%<>{}|\\^\"!*'()$");

        let second: serde_json::Value = serde_json::from_str(lines[1])?;
        assert_eq!(second["value"].as_str().unwrap(), "line\nbreak");

        Ok(())
    }

    #[test]
    fn strings_only_skips_numbers_and_apis() -> Result<()> {
        let buf = get_buf("altsvc.c.obj");
        let full = extract_buf_features_with_options(lancelot::workspace::config::empty(), &buf, false)?;
        let only = extract_buf_features_with_options(lancelot::workspace::config::empty(), &buf, true)?;

        assert_eq!(full.len(), only.len());
        for (va, full_desc) in &full {
            let only_desc = &only[va];
            assert_eq!(full_desc.features.strings, only_desc.features.strings);
            assert!(only_desc.features.numbers.is_empty());
            assert!(only_desc.features.apis.is_empty());
        }

        Ok(())
    }
}
