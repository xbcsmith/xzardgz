use xzardgz::scanner::sast::SastEngine;
use xzardgz::scanner::sast::config::SastEngineConfig;
use xzardgz::scanner::sast::rule::ir::CompileOutcome;
use xzardgz::scanner::sast::rule::parse::parse_and_compile;

#[test]
#[ignore = "requires SC_RULE and SC_FILE environment variables"]
fn scratch() {
    let Ok(rule_path) = std::env::var("SC_RULE") else {
        eprintln!("SKIP: SC_RULE is not set");
        return;
    };
    let Ok(file_path) = std::env::var("SC_FILE") else {
        eprintln!("SKIP: SC_FILE is not set");
        return;
    };

    let yaml = std::fs::read_to_string(&rule_path)
        .unwrap_or_else(|e| panic!("failed to read SC_RULE '{rule_path}': {e}"));
    let src = std::fs::read_to_string(&file_path)
        .unwrap_or_else(|e| panic!("failed to read SC_FILE '{file_path}': {e}"));

    // SAFETY: Creating a temporary directory in a scratch test cannot recover meaningfully.
    let tmp = tempfile::tempdir().expect("tempdir creation must succeed");
    let target_file = tmp.path().join("a.rs");
    std::fs::write(&target_file, src)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", target_file.display()));

    let outcomes = parse_and_compile(&yaml)
        .unwrap_or_else(|e| panic!("failed to parse rule YAML '{rule_path}': {e}"));
    let mut rules = Vec::new();
    for outcome in outcomes {
        match outcome {
            Ok(CompileOutcome::Compiled(rule)) => rules.push(rule),
            Ok(CompileOutcome::Skipped { rule_id, reasons }) => {
                panic!("rule '{rule_id}' was skipped: {reasons:?}");
            }
            Err(e) => panic!("failed to compile rule: {e}"),
        }
    }

    let mut engine = SastEngine::new(SastEngineConfig::new())
        .unwrap_or_else(|e| panic!("failed to create SastEngine: {e}"));
    engine
        .with_rules(rules)
        .unwrap_or_else(|e| panic!("failed to load rules into SastEngine: {e}"));
    let report = engine
        .scan(tmp.path())
        .unwrap_or_else(|e| panic!("SAST scan failed: {e}"));
    for m in report.matches {
        eprintln!(
            "MATCH {} {}:{} {:?}",
            m.rule_id, m.start.line, m.start.col, m.snippet.text
        );
    }
}
