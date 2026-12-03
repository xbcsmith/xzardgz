use xzardgz::scanner::sast::SastEngine;
use xzardgz::scanner::sast::config::SastEngineConfig;
use xzardgz::scanner::sast::rule::ir::CompileOutcome;
use xzardgz::scanner::sast::rule::parse::parse_and_compile;
#[test]
fn scratch() {
    let yaml = std::fs::read_to_string(std::env::var("SC_RULE").unwrap()).unwrap();
    let src = std::fs::read_to_string(std::env::var("SC_FILE").unwrap()).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.rs"), src).unwrap();
    let mut rules = vec![];
    for o in parse_and_compile(&yaml).unwrap() {
        match o.unwrap() {
            CompileOutcome::Compiled(r) => rules.push(r),
            s => panic!("{s:?}"),
        }
    }
    let mut e = SastEngine::new(SastEngineConfig::new()).unwrap();
    e.with_rules(rules).unwrap();
    let r = e.scan(tmp.path()).unwrap();
    for m in r.matches {
        eprintln!(
            "MATCH {} {}:{} {:?}",
            m.rule_id, m.start.line, m.start.col, m.snippet.text
        );
    }
}
