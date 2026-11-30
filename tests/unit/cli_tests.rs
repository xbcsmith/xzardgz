//! CLI argument parsing integration tests.
//!
//! These tests verify that the Phase 1 command surface is correctly accepted
//! or rejected by the clap parser, and that all new subcommand forms parse
//! into the expected argument types.

use clap::{CommandFactory, Parser, error::ErrorKind};
use xzardgz::cli::{AuthProvider, Cli, Commands};

const PHASE_1_COMMANDS: [&str; 7] = ["run", "scan", "plugin", "watch", "auth", "prompts", "mcp"];

/// Verifies that all Phase 1 product commands are accepted by clap's help
/// system. Passing `--help` after any recognised subcommand must yield a
/// `DisplayHelp` error kind, confirming the command is registered.
#[test]
fn test_cli_accepts_phase_1_product_commands() {
    for command_name in PHASE_1_COMMANDS {
        let result = Cli::command().try_get_matches_from(["xzardgz", command_name, "--help"]);

        match result {
            Err(error) if error.kind() == ErrorKind::DisplayHelp => {}
            Err(error) => panic!(
                "expected `{}` to be accepted by clap help parsing, got {:?}: {}",
                command_name,
                error.kind(),
                error
            ),
            Ok(_) => panic!(
                "expected `{}` help parsing to return DisplayHelp, but parsing succeeded",
                command_name
            ),
        }
    }
}

/// Verifies that the legacy `chat` command is not present in the Phase 1
/// command surface.
#[test]
fn test_cli_rejects_legacy_chat_command() {
    let result = Cli::try_parse_from(["xzardgz", "chat", "--message", "hello"]);

    assert!(
        result.is_err(),
        "legacy `chat` command should be rejected by the Phase 1 CLI surface"
    );
}

/// Verifies that the legacy `generate` command is not present in the Phase 1
/// command surface.
#[test]
fn test_cli_rejects_legacy_generate_command() {
    let result = Cli::try_parse_from([
        "xzardgz",
        "generate",
        "--repository",
        ".",
        "--category",
        "tutorial",
        "--topic",
        "getting-started",
        "--output",
        "docs",
    ]);

    assert!(
        result.is_err(),
        "legacy `generate` command should be rejected by the Phase 1 CLI surface"
    );
}

/// Verifies that `run` with no arguments parses successfully at the clap
/// level. The validation error (neither plan nor plugin supplied) is raised
/// at runtime inside `execute`, not during argument parsing.
#[test]
fn test_run_command_requires_plan_or_plugin() {
    let result = Cli::try_parse_from(["xzardgz", "run"]);
    assert!(
        result.is_ok(),
        "xzardgz run with no args should parse at the clap level, got: {:?}",
        result.err()
    );
}

/// Verifies that `scan` with only the default repository argument parses
/// successfully.
#[test]
fn test_scan_command_with_defaults_parses_correctly() {
    let result = Cli::try_parse_from(["xzardgz", "scan"]);
    assert!(
        result.is_ok(),
        "xzardgz scan with defaults should parse, got: {:?}",
        result.err()
    );
    if let Ok(cli) = result {
        if let Commands::Scan(args) = cli.command {
            assert_eq!(args.repository, ".", "default repository should be '.'");
        } else {
            panic!("expected Scan command");
        }
    }
}

/// Verifies that `watch` with no arguments (all optional) parses correctly.
#[test]
fn test_watch_command_with_defaults_parses_correctly() {
    let result = Cli::try_parse_from(["xzardgz", "watch"]);
    assert!(
        result.is_ok(),
        "xzardgz watch with no args should parse, got: {:?}",
        result.err()
    );
}

/// Verifies that `auth login openai` produces the expected argument structure.
#[test]
fn test_auth_login_openai_parses_correctly() {
    let result = Cli::try_parse_from(["xzardgz", "auth", "login", "openai"]);
    assert!(
        result.is_ok(),
        "xzardgz auth login openai should parse, got: {:?}",
        result.err()
    );
    if let Ok(cli) = result {
        if let Commands::Auth { command } = cli.command {
            use xzardgz::cli::AuthCommands;
            if let AuthCommands::Login { provider } = command {
                assert_eq!(provider, AuthProvider::Openai);
            } else {
                panic!("expected Login subcommand");
            }
        } else {
            panic!("expected Auth command");
        }
    }
}

/// Verifies that `plugin list` produces a `PluginCommands::List` variant.
#[test]
fn test_plugin_list_parses_correctly() {
    let result = Cli::try_parse_from(["xzardgz", "plugin", "list"]);
    assert!(
        result.is_ok(),
        "xzardgz plugin list should parse, got: {:?}",
        result.err()
    );
    if let Ok(cli) = result {
        if let Commands::Plugin { command } = cli.command {
            use xzardgz::cli::PluginCommands;
            assert!(
                matches!(command, PluginCommands::List),
                "expected PluginCommands::List"
            );
        } else {
            panic!("expected Plugin command");
        }
    }
}

/// Verifies that `mcp validate` produces a `McpCommands::Validate` variant.
#[test]
fn test_mcp_validate_parses_correctly() {
    let result = Cli::try_parse_from(["xzardgz", "mcp", "validate"]);
    assert!(
        result.is_ok(),
        "xzardgz mcp validate should parse, got: {:?}",
        result.err()
    );
    if let Ok(cli) = result {
        if let Commands::Mcp { command } = cli.command {
            use xzardgz::cli::McpCommands;
            assert!(
                matches!(command, McpCommands::Validate),
                "expected McpCommands::Validate"
            );
        } else {
            panic!("expected Mcp command");
        }
    }
}

/// Verifies that `prompts show-order` produces a `PromptsCommands::ShowOrder`
/// variant.
#[test]
fn test_prompts_show_order_parses_correctly() {
    let result = Cli::try_parse_from(["xzardgz", "prompts", "show-order"]);
    assert!(
        result.is_ok(),
        "xzardgz prompts show-order should parse, got: {:?}",
        result.err()
    );
    if let Ok(cli) = result {
        if let Commands::Prompts { command } = cli.command {
            use xzardgz::cli::PromptsCommands;
            assert!(
                matches!(command, PromptsCommands::ShowOrder),
                "expected PromptsCommands::ShowOrder"
            );
        } else {
            panic!("expected Prompts command");
        }
    }
}

// ---------------------------------------------------------------------------
// sast scan
// ---------------------------------------------------------------------------

mod sast_scan {
    use std::path::{Path, PathBuf};

    use clap::{Parser, error::ErrorKind};
    use xzardgz::cli::{Cli, Commands, SastCommands, SastOutputFormat, SastScanArgs};
    use xzardgz::commands::sast::execute_with_writer;
    use xzardgz::config::Config;

    fn parse_args(argv: &[&str]) -> Result<SastScanArgs, clap::Error> {
        let mut full = vec!["xzardgz", "sast", "scan"];
        full.extend_from_slice(argv);
        match Cli::try_parse_from(full)?.command {
            Commands::Sast {
                command: SastCommands::Scan(args),
            } => Ok(args),
            other => panic!("expected sast scan, got {other:?}"),
        }
    }

    fn fixture_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("a.rs"),
            "fn f() { md5::compute(b\"x\"); }\n",
        )
        .expect("write fixture");
        dir
    }

    /// Run a scan through clap parsing and return what was written to the
    /// stdout-equivalent writer.
    fn run_to_string(argv: &[&str]) -> String {
        let args = parse_args(argv).expect("args must parse");
        let mut buf: Vec<u8> = Vec::new();
        execute_with_writer(args, Config::default(), &mut buf).expect("scan must succeed");
        String::from_utf8(buf).expect("utf8 output")
    }

    fn load_schema(rel: &str) -> serde_json::Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        let text = std::fs::read_to_string(&path).expect("schema file must exist");
        serde_json::from_str(&text).expect("schema must be JSON")
    }

    fn assert_schema_valid(schema_rel: &str, doc: &serde_json::Value) {
        let schema = load_schema(schema_rel);
        let validator = jsonschema::validator_for(&schema).expect("schema must compile");
        let errors: Vec<String> = validator.iter_errors(doc).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "schema validation failed: {errors:?}");
    }

    #[test]
    fn test_sast_scan_default_format_is_json_array_on_stdout() {
        let dir = fixture_dir();
        let out = run_to_string(&[dir.path().to_str().expect("utf8 path")]);
        let v: serde_json::Value = serde_json::from_str(&out).expect("stdout must be JSON");
        let arr = v.as_array().expect("json format is an array");
        assert!(!arr.is_empty(), "md5 fixture must yield a finding");
    }

    #[test]
    fn test_sast_scan_sarif_format_is_schema_valid() {
        let dir = fixture_dir();
        let out = run_to_string(&[dir.path().to_str().expect("utf8 path"), "--format", "sarif"]);
        let v: serde_json::Value = serde_json::from_str(&out).expect("SARIF must be JSON");
        assert_eq!(v["version"], "2.1.0");
        assert_schema_valid("testdata/sarif/sarif-2.1.0.schema.json", &v);
        let results = v["runs"][0]["results"].as_array().expect("results array");
        assert!(!results.is_empty());
    }

    #[test]
    fn test_sast_scan_cyclonedx_format_is_schema_valid() {
        let dir = fixture_dir();
        let out = run_to_string(&[
            dir.path().to_str().expect("utf8 path"),
            "--format",
            "cyclonedx",
        ]);
        let v: serde_json::Value = serde_json::from_str(&out).expect("BOM must be JSON");
        assert_eq!(v["bomFormat"], "CycloneDX");
        assert_schema_valid("testdata/cyclonedx/bom-1.7.schema.json", &v);
    }

    #[test]
    fn test_sast_scan_output_flag_writes_file_and_not_stdout() {
        let dir = fixture_dir();
        let out_dir = tempfile::tempdir().expect("tempdir");
        let out_file: PathBuf = out_dir.path().join("report.sarif");
        let args = parse_args(&[
            dir.path().to_str().expect("utf8 path"),
            "--format",
            "sarif",
            "--output",
            out_file.to_str().expect("utf8 path"),
        ])
        .expect("args must parse");
        assert_eq!(args.format, SastOutputFormat::Sarif);
        let mut buf: Vec<u8> = Vec::new();
        execute_with_writer(args, Config::default(), &mut buf).expect("scan must succeed");
        assert!(buf.is_empty());
        let text = std::fs::read_to_string(&out_file).expect("output file must exist");
        let v: serde_json::Value = serde_json::from_str(&text).expect("file must be JSON");
        assert_schema_valid("testdata/sarif/sarif-2.1.0.schema.json", &v);
    }

    #[test]
    fn test_sast_scan_missing_path_is_usage_error() {
        let err = Cli::try_parse_from(["xzardgz", "sast", "scan"]).expect_err("must fail");
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn test_sast_scan_invalid_format_is_usage_error() {
        let err = Cli::try_parse_from(["xzardgz", "sast", "scan", ".", "--format", "yaml"])
            .expect_err("must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidValue);
    }

    #[test]
    fn test_sast_scan_invalid_severity_is_usage_error() {
        let err = Cli::try_parse_from(["xzardgz", "sast", "scan", ".", "--severity", "bogus"])
            .expect_err("must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidValue);
    }

    #[test]
    fn test_sast_scan_plan_severity_levels_filter_findings() {
        let dir = fixture_dir();
        let p = dir.path().to_str().expect("utf8 path");
        let all: Vec<serde_json::Value> =
            serde_json::from_str(&run_to_string(&[p, "--severity", "info"])).expect("json");
        let high: Vec<serde_json::Value> =
            serde_json::from_str(&run_to_string(&[p, "--severity", "high"])).expect("json");
        assert!(high.len() <= all.len());
        assert!(high.iter().all(|m| m["severity"] == "ERROR"));
    }

    /// Scan the repository's own `src/scanner/sast` tree with the builtin
    /// rules and validate the SARIF output against the vendored schema.
    #[test]
    fn test_sast_scan_self_scan_sarif_is_schema_valid() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/scanner/sast");
        let out = run_to_string(&[
            target.to_str().expect("utf8 path"),
            "--format",
            "sarif",
            "--severity",
            "info",
        ]);
        let v: serde_json::Value = serde_json::from_str(&out).expect("SARIF must be JSON");
        assert_schema_valid("testdata/sarif/sarif-2.1.0.schema.json", &v);
    }
}
