//! Criterion benchmark for policy evaluation with 200 rules (NFR-PERF-2: p99 <= 50 us).

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use mcproxy::config::{ArgConstraintConfig, Config, Effect, RuleConfig};
use mcproxy::policy::{EvalContext, PolicyEngine};
use serde_json::json;
use std::collections::BTreeMap;

fn build_200_rule_engine() -> PolicyEngine {
    let mut rules = Vec::with_capacity(200);
    for i in 0..198 {
        let mut args = BTreeMap::new();
        args.insert(
            "/path".to_string(),
            ArgConstraintConfig {
                path_within: Some(vec![format!("/data/team_{i}/docs")]),
                ..ArgConstraintConfig::default()
            },
        );
        rules.push(RuleConfig {
            id: format!("rule-{i}"),
            agents: vec![format!("agent-{i}")],
            tools: vec!["fs__read_file".into()],
            effect: Effect::Allow,
            args,
            when: None,
        });
    }
    let mut target_args = BTreeMap::new();
    target_args.insert(
        "/path".to_string(),
        ArgConstraintConfig {
            path_within: Some(vec!["/data/docs".into()]),
            ..ArgConstraintConfig::default()
        },
    );
    rules.push(RuleConfig {
        id: "target-allow".into(),
        agents: vec!["research-bot".into()],
        tools: vec!["fs__read_file".into()],
        effect: Effect::Allow,
        args: target_args,
        when: None,
    });
    rules.push(RuleConfig {
        id: "never-delete".into(),
        agents: vec!["*".into()],
        tools: vec!["fs__delete_*".into()],
        effect: Effect::Deny,
        args: BTreeMap::new(),
        when: None,
    });

    let cfg = Config {
        rules,
        ..Config::default()
    };
    PolicyEngine::from_config(&cfg).expect("compile 200-rule policy")
}

fn policy_eval(c: &mut Criterion) {
    let engine = build_200_rule_engine();
    let args = json!({ "path": "/data/docs/guide/intro.md" });
    let ctx = EvalContext::default();

    c.bench_function("policy_eval_200_rules", |b| {
        b.iter(|| {
            black_box(engine.evaluate(
                black_box("research-bot"),
                black_box("fs__read_file"),
                black_box(&args),
                black_box(&ctx),
            ))
        })
    });
}

criterion_group!(benches, policy_eval);
criterion_main!(benches);
