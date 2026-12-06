//! budget_test.go, awsbudget_test.go, awsowner_test.go
use crate::awsbudget::{
    AWS_BILLED_EVERY, AWS_BUDGET_REGIONS, AwsAddress, AwsBilled, AwsBucket, AwsCostApi, AwsCoster,
    AwsInstance, AwsInventory, AwsSnapshot, AwsVolume, aws_budget_buckets, aws_burn_rate,
    aws_instance_rate, aws_list_regions, aws_storage_rate,
};
use crate::awsowner::{GITHUB_RUN, GhRun};
use crate::budget::{
    BUDGET_DM, BUDGET_PAUSE, BudgetActions, BudgetState, MAX_DELTA_H, SpendSample, apply_sample,
    budget_thresholds,
};
use crate::router::{Busy, Router};
use crate::state::Session;
use crate::testutil::{TestServer, new_test_router, new_test_router_on, serial};
use anyhow::{Result, anyhow};
use jarvis_go::GoTime;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn near(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

fn at(y: i32, mo: u8, d: u8, h: u8, mi: u8) -> GoTime {
    let date = time::Date::from_calendar_date(
        y,
        time::Month::try_from(mo).unwrap_or(time::Month::January),
        d,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    GoTime(Some(
        date.with_hms(h, mi, 0)
            .unwrap_or_else(|e| panic!("{e}"))
            .assume_utc(),
    ))
}

fn hours(n: i64) -> time::Duration {
    time::Duration::hours(n)
}

fn mins(n: i64) -> time::Duration {
    time::Duration::minutes(n)
}

struct FakeAws {
    inv: AwsInventory,
    billed: f64,
    calls: AtomicUsize,
}

impl AwsCoster for FakeAws {
    fn inventory(&self, _now: GoTime) -> (AwsInventory, Option<anyhow::Error>) {
        (self.inv.clone(), None)
    }
    fn billed(&self, _month: &str) -> (Result<f64>, String) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        (Ok(self.billed), "795109470764".into())
    }
}

fn smp(aws: f64, billed: Option<AwsBilled>) -> SpendSample {
    SpendSample {
        aws_rate: aws,
        fabric_rate: 0.0,
        billed,
    }
}

/// the effects the budget tick takes (BUDGET_PAUSE / BUDGET_DM are fn pointers: their record is here)
static PAUSED: Mutex<Vec<String>> = Mutex::new(vec![]);
static DMS: Mutex<Vec<String>> = Mutex::new(vec![]);
static S2_BUSY: AtomicBool = AtomicBool::new(false);

fn fake_pause(_: &Arc<Router>, sid: &str) -> Result<()> {
    if sid == "s2" && S2_BUSY.load(Ordering::SeqCst) {
        return Err(anyhow::Error::new(Busy(String::new())));
    }
    PAUSED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(sid.into());
    Ok(())
}

fn fake_dm(_: &Arc<Router>, text: &str) {
    DMS.lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(text.into());
}

/// the fakes in place until dropped
struct Effects;

impl Effects {
    fn install(s2_busy: bool) -> Effects {
        PAUSED.lock().unwrap_or_else(|e| e.into_inner()).clear();
        DMS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        S2_BUSY.store(s2_busy, Ordering::SeqCst);
        *BUDGET_PAUSE.lock().unwrap_or_else(|e| e.into_inner()) = Some(fake_pause);
        *BUDGET_DM.lock().unwrap_or_else(|e| e.into_inner()) = Some(fake_dm);
        Effects
    }
    fn paused(&self) -> String {
        PAUSED.lock().unwrap_or_else(|e| e.into_inner()).join(",")
    }
    fn dms(&self) -> Vec<String> {
        DMS.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Drop for Effects {
    fn drop(&mut self) {
        *BUDGET_PAUSE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *BUDGET_DM.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

fn put_session(r: &Router, id: &str, machine: &str, label: &str, state: &str) {
    r.st.do_(|d| {
        d.sessions.insert(
            id.into(),
            Session {
                id: id.into(),
                machine_id: machine.into(),
                label: label.into(),
                state: state.into(),
                runner: "aws".into(),
                ..Default::default()
            },
        );
    });
}

fn link(r: &Router, machine: &str, sid: &str) {
    r.st.do_(|d| {
        d.machines.insert(machine.into(), sid.into());
    });
}

#[test]
fn apply_sample_steps() {
    let t0 = at(2026, 10, 9, 0, 0);
    let (s, a, _) = apply_sample(None, t0, &smp(1.0, None), 30.0, 25.0);
    assert!(
        s.spent_usd == 0.0 && a == BudgetActions::default() && s.month == "2026-10",
        "{s:?}"
    );
    // a gap longer than MAX_DELTA_H bills only MAX_DELTA_H
    let (mut s, _, dh) = apply_sample(
        Some(&s),
        t0.add(hours(10)),
        &smp(1.0, None),
        30.0,
        25.0,
    );
    assert!(dh == MAX_DELTA_H && s.spent_usd == 6.0, "gap {dh} {s:?}");
    // clock going backwards bills nothing
    let (s2, _, dh) = apply_sample(Some(&s), t0.add(hours(9)), &smp(1.0, None), 30.0, 25.0);
    assert!(dh == 0.0 && s2.spent_usd == 6.0, "backwards {dh} {s2:?}");
    let next = |s: &BudgetState| s.last_sample_at.unwrap_or_default().add(hours(1));
    // warn once
    s.spent_usd = 24.5;
    s.aws_usd = 24.5;
    let (s, a, _) = apply_sample(Some(&s), next(&s), &smp(1.0, None), 30.0, 25.0);
    assert!(a.warn_dm && !a.enforce && s.warned, "warn {s:?} {a:?}");
    let (mut s, a, _) = apply_sample(Some(&s), next(&s), &smp(1.0, None), 30.0, 25.0);
    assert!(!a.warn_dm, "warned twice");
    // cap: DM once, enforce every tick
    s.spent_usd = 29.5;
    s.aws_usd = 29.5;
    let (s, a, _) = apply_sample(Some(&s), next(&s), &smp(1.0, None), 30.0, 25.0);
    assert!(
        a.enforce && a.cap_dm && s.capped && s.capped_at.is_some(),
        "cap {s:?} {a:?}"
    );
    let (s, a, _) = apply_sample(Some(&s), next(&s), &smp(0.0, None), 30.0, 25.0);
    assert!(a.enforce && !a.cap_dm, "still capped {a:?}");
    // a new month starts from zero
    let (s, a, _) = apply_sample(
        Some(&s),
        at(2026, 11, 1, 0, 1),
        &smp(1.0, None),
        30.0,
        25.0,
    );
    assert!(
        s.month == "2026-11" && s.spent_usd == 0.0 && !s.capped && !s.warned && !a.enforce,
        "new month {s:?} {a:?}"
    );
    // straight past both lines: the cap, without a warn DM
    let last = s.last_sample_at.unwrap_or_default();
    let jump = BudgetState {
        month: "2026-11".into(),
        spent_usd: 20.0,
        aws_usd: 20.0,
        last_sample_at: Some(last),
        ..Default::default()
    };
    let (_, a, _) = apply_sample(
        Some(&jump),
        last.add(hours(5)),
        &smp(3.0, None),
        30.0,
        25.0,
    );
    assert!(a.cap_dm && !a.warn_dm, "jump {a:?}");
}

/// raising the lines mid-month re-arms them: warned at 25, the warn line moved to 35 → one DM at 35, one at 40
#[test]
fn raised_lines_rearm() {
    let t0 = at(2026, 10, 20, 12, 0);
    let st = BudgetState {
        month: "2026-10".into(),
        spent_usd: 28.0,
        aws_usd: 28.0,
        warned: true,
        last_sample_at: Some(t0),
        ..Default::default()
    };
    let (s, a, _) = apply_sample(
        Some(&st),
        t0.add(hours(1)),
        &smp(1.0, None),
        40.0,
        35.0,
    );
    assert!(
        !s.warned && a == BudgetActions::default(),
        "not re-armed {s:?} {a:?}"
    );
    let (s, a, _) = apply_sample(Some(&s), t0.add(hours(8)), &smp(1.0, None), 40.0, 35.0);
    assert!(a.warn_dm && s.warned, "no DM at 35 {s:?} {a:?}");
    let (_, a, _) = apply_sample(Some(&s), t0.add(hours(9)), &smp(1.0, None), 40.0, 35.0);
    assert!(!a.warn_dm && !a.cap_dm, "DM twice {a:?}");
    // capped at 30, the cap raised to 40: no longer capped until 40
    let st = BudgetState {
        month: "2026-10".into(),
        spent_usd: 31.0,
        aws_usd: 31.0,
        warned: true,
        capped: true,
        capped_at: Some(t0),
        last_sample_at: Some(t0),
        ..Default::default()
    };
    let (s, a, _) = apply_sample(
        Some(&st),
        t0.add(hours(1)),
        &smp(1.0, None),
        40.0,
        35.0,
    );
    assert!(
        !s.capped && !a.enforce && !s.warned,
        "still capped {s:?} {a:?}"
    );
}

#[test]
fn thresholds() {
    let env = |m: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            m.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
                .unwrap_or_default()
        }
    };
    assert_eq!(budget_thresholds(env(&[])), (50.0, 45.0));
    assert_eq!(
        budget_thresholds(env(&[("BUDGET_USD", "50")])),
        (50.0, 40.0)
    );
    assert_eq!(
        budget_thresholds(env(&[
            ("BUDGET_USD", "0"),
            ("BUDGET_WARN_USD", "0")
        ])),
        (0.0, 0.0)
    );
}

fn budget_view(r: &Router) -> Value {
    r.load_budget_view()
}

/// only the leading replica ticks; the other replica's /api/state shows the same figures
#[test]
fn budget_view_on_every_replica() {
    let _g = serial();
    let t = new_test_router();
    let leader = t.arc();
    let (other, _dir) = new_test_router_on(&t);
    let aws = FakeAws {
        inv: AwsInventory {
            instances: vec![inst("i-1", "eu-west-2", "t3.medium", "running")],
            ..Default::default()
        },
        billed: 0.0,
        calls: AtomicUsize::new(0),
    };
    let t0 = at(2026, 10, 9, 0, 0);
    leader
        .budget_tick(Some(&aws), t0, 30.0, 25.0)
        .expect("tick");
    leader
        .budget_tick(Some(&aws), t0.add(hours(1)), 30.0, 25.0)
        .expect("tick");
    leader.bb_budget_tick(&[], t0, 10.0, 8.0);
    let mut out = Map::new();
    for h in crate::features::state_hooks() {
        h(&other, &mut out);
    }
    let (b, bb) = (&out["budget"], &out["browserbaseBudget"]);
    assert!(
        b["capUsd"] == 30.0
            && b["spentUsd"].as_f64().unwrap_or(0.0) > 0.0
            && b["running"] == 1
            && bb["capUsd"] == 10.0,
        "budget {b} bb {bb}"
    );
}

fn inst(id: &str, region: &str, typ: &str, state: &str) -> AwsInstance {
    AwsInstance {
        id: id.into(),
        region: region.into(),
        type_: typ.into(),
        state: state.into(),
        ..Default::default()
    }
}

#[test]
fn aws_burn_rate_of_an_inventory() {
    let ip = |mut i: AwsInstance, ip: &str| {
        i.public_ip = ip.into();
        i
    };
    let inv = AwsInventory {
        instances: vec![
            ip(inst("i-1", "eu-west-2", "t3.medium", "running"), "1.2.3.4"),
            ip(
                inst("i-2", "ap-northeast-1", "r7i.2xlarge", "running"),
                "5.6.7.8",
            ),
            inst("i-3", "eu-west-2", "t3.large", "stopped"),
            inst("i-4", "eu-west-2", "t3.medium", "terminated"),
            inst("i-5", "eu-west-2", "x9.huge", "running"),
        ],
        volumes: vec![
            AwsVolume {
                region: "eu-west-2".into(),
                state: "in-use".into(),
                size_gb: 40,
                ..Default::default()
            },
            AwsVolume {
                region: "ap-southeast-1".into(),
                state: "available".into(),
                size_gb: 10,
                ..Default::default()
            },
            AwsVolume {
                region: "eu-west-2".into(),
                state: "deleting".into(),
                size_gb: 999,
                ..Default::default()
            },
        ],
        snapshots: vec![
            AwsSnapshot {
                region: "eu-west-2".into(),
                state: "completed".into(),
                volume_gb: 20,
                bytes: 10 << 30,
                ..Default::default()
            },
            AwsSnapshot {
                region: "ap-southeast-1".into(),
                state: "completed".into(),
                volume_gb: 20,
                ..Default::default()
            },
        ],
        addresses: vec![
            AwsAddress {
                region: "eu-west-2".into(),
                public_ip: "1.2.3.4".into(),
            },
            AwsAddress {
                region: "eu-west-2".into(),
                public_ip: "9.9.9.9".into(),
            },
        ],
        buckets: vec![],
    };
    let b = aws_burn_rate(&inv);
    let want = 0.0472
        + 0.6384
        + 2.5536
        + (40.0 * 0.0928 + 10.0 * 0.096) / 730.0
        + (10.0 * 0.053 + 20.0 * 0.05) / 730.0
        + 3.0 * 0.005;
    assert!(
        (b.rate_per_hour - want).abs() <= 1e-9
            && b.running == 3
            && b.volumes == 2
            && b.volume_gb == 50
            && b.snapshots == 2
            && b.ipv4 == 3,
        "{b:?}, want {want:.6}"
    );
    assert_eq!(b.unknown_types.join(","), "eu-west-2/x9.huge");
    for region in AWS_BUDGET_REGIONS {
        for typ in [
            "t3.medium",
            "t3.large",
            "m7i.xlarge",
            "m7i.2xlarge",
            "r7i.2xlarge",
            "r7i.4xlarge",
            "r7i.8xlarge",
        ] {
            assert!(
                aws_instance_rate(region, typ).1,
                "no price for {typ} in {region}"
            );
        }
        let (g, s) = aws_storage_rate(region);
        assert!(g != 0.0 && s != 0.0, "no storage price in {region}");
    }
}

/// Fly and AWS fill one pool; Cost Explorer's figure is a floor under the AWS part
/// the fabric's part of the AWS spend: everything in its region, its image bucket at S3's rate (2026-11-20: hosts in
/// eu-central-1 were not in the estimate at all, and the bucket's 190 GB was counted only by Cost Explorer)
#[test]
fn fabric_part() {
    let ip = |mut i: AwsInstance, ip: &str| {
        i.public_ip = ip.into();
        i
    };
    let inv = AwsInventory {
        instances: vec![
            ip(inst("i-s", "eu-west-2", "t3.medium", "running"), "1.1.1.1"),
            ip(
                inst("i-f", "eu-central-1", "m7i.xlarge", "running"),
                "2.2.2.2",
            ),
            inst("i-b", "eu-central-1", "t3.large", "pending"),
        ],
        volumes: vec![
            AwsVolume {
                region: "eu-central-1".into(),
                state: "in-use".into(),
                size_gb: 220,
                ..Default::default()
            },
            AwsVolume {
                region: "eu-west-2".into(),
                state: "in-use".into(),
                size_gb: 40,
                ..Default::default()
            },
        ],
        snapshots: vec![AwsSnapshot {
            region: "eu-central-1".into(),
            state: "completed".into(),
            volume_gb: 220,
            bytes: 10 << 30,
            ..Default::default()
        }],
        buckets: vec![AwsBucket {
            region: "eu-central-1".into(),
            name: "jarvis4-fabric-images".into(),
            bytes: 190 << 30,
        }],
        ..Default::default()
    };
    let b = aws_burn_rate(&inv);
    let fabric =
        0.2415 + 220.0 * 0.0952 / 730.0 + 10.0 * 0.054 / 730.0 + 0.005 + 190.0 * 0.0245 / 730.0;
    let all = fabric + 0.0472 + 40.0 * 0.0928 / 730.0 + 0.005;
    assert!(
        near(b.fabric_rate_per_hour, fabric)
            && near(b.rate_per_hour, all)
            && b.fabric_running == 1
            && near(b.bucket_gb, 190.0),
        "{b:?}, want fabric {fabric:.6} of {all:.6}"
    );
    let t0 = at(2026, 11, 20, 0, 0);
    let prev = BudgetState {
        month: "2026-11".into(),
        last_sample_at: Some(t0),
        ..Default::default()
    };
    let sample = SpendSample {
        aws_rate: all,
        fabric_rate: fabric,
        ..Default::default()
    };
    let (s, _, _) = apply_sample(Some(&prev), t0.add(hours(2)), &sample, 100.0, 90.0);
    assert!(
        near(s.fabric_usd, 2.0 * fabric) && near(s.aws_usd, 2.0 * all),
        "{s:?}"
    );
}

/// over the cap a fabric session pauses too (its machine is hermit's sandbox, in no Fly or AWS listing), and the
/// fabric's own hosts are neither paused, named as strangers, nor listed as instances with no owner (2026-11-20)
#[test]
fn budget_cap_pauses_fabric_sessions() {
    let _g = serial();
    let t = new_test_router();
    let r = t.arc();
    r.st.do_(|d| {
        d.sessions.insert(
            "sf".into(),
            Session {
                id: "sf".into(),
                machine_id: "x0123".into(),
                label: "on the fabric".into(),
                state: "frozen".into(),
                runner: "fabric".into(),
                fabric: Some(crate::fabricrunner::FabricLine {
                    conversation: "c-sf".into(),
                    machine: "x0123".into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        d.machines.insert("x0123".into(), "sf".into());
        d.budget = Some(BudgetState {
            month: "2026-11".into(),
            spent_usd: 99.9,
            ..Default::default()
        });
    });
    let fx = Effects::install(false);
    let mut host = inst("i-host", "eu-central-1", "m7i.xlarge", "running");
    host.public_ip = "3.3.3.3".into();
    let aws = FakeAws {
        inv: AwsInventory {
            instances: vec![host],
            ..Default::default()
        },
        billed: 0.0,
        calls: AtomicUsize::new(0),
    };
    let (a, _) = r
        .budget_tick(Some(&aws), at(2026, 11, 20, 0, 0), 50.0, 45.0)
        .expect("tick");
    assert!(a.enforce && fx.paused() == "sf", "{a:?} {}", fx.paused());
    let dms = fx.dms();
    assert!(dms.len() == 1 && !dms[0].contains("i-host"), "{dms:?}");
    let v = budget_view(&r);
    let ap = &v["aws"];
    assert_eq!(
        ap["other"].as_array().map(Vec::len),
        Some(0),
        "the fabric's host listed as no one's: {ap}"
    );
    let f = &ap["fabric"];
    assert!(
        f["hosts"] == 1 && near(f["ratePerHour"].as_f64().unwrap_or(0.0), 0.2415 + 0.005),
        "fabric {f}"
    );
}

#[test]
fn one_pool() {
    let t0 = at(2026, 11, 4, 0, 0);
    let st = BudgetState {
        month: "2026-11".into(),
        spent_usd: 20.0,
        aws_usd: 20.0,
        last_sample_at: Some(t0),
        ..Default::default()
    };
    let (s, _, _) = apply_sample(Some(&st), t0.add(hours(1)), &smp(2.0, None), 50.0, 45.0);
    assert!(
        near(s.spent_usd, 22.0) && near(s.aws_usd, 22.0) && near(s.pool(), 22.0),
        "{s:?}"
    );
    let bill = |usd: f64| AwsBilled {
        month: "2026-11".into(),
        usd,
        at: t0,
    };
    let (s, a, _) = apply_sample(
        Some(&s),
        t0.add(hours(2)),
        &smp(2.0, Some(bill(46.0))),
        50.0,
        45.0,
    );
    assert!(
        near(s.aws_part(), 46.0) && near(s.pool(), 46.0) && a.warn_dm,
        "{s:?} {a:?}"
    );
    let (s, a, _) = apply_sample(Some(&s), t0.add(hours(3)), &smp(30.0, None), 50.0, 45.0);
    assert!(
        near(s.aws_usd, 54.0)
            && near(s.aws_part(), 54.0)
            && near(s.pool(), 54.0)
            && a.enforce
            && a.cap_dm,
        "{s:?} {a:?}"
    );
    let (s, _, _) = apply_sample(
        Some(&s),
        at(2026, 12, 1, 0, 1),
        &smp(0.0, Some(bill(99.0))),
        50.0,
        45.0,
    );
    assert!(s.pool() == 0.0 && s.aws_billed_usd == 0.0, "{s:?}");
}

#[test]
fn budget_tick_pauses_aws_sessions() {
    let _g = serial();
    let t = new_test_router();
    let r = t.arc();
    put_session(&r, "s1", "i-aaa", "one", "started");
    put_session(&r, "s2", "i-bbb", "two", "started");
    link(&r, "i-aaa", "s1");
    link(&r, "i-bbb", "s2");
    let fx = Effects::install(true);
    let mut aaa = inst("i-aaa", "eu-west-2", "t3.medium", "running");
    aaa.public_ip = "1.1.1.1".into();
    let mut bbb = inst("i-bbb", "eu-west-2", "t3.medium", "running");
    bbb.public_ip = "1.1.1.2".into();
    let mut bake = inst("i-bake", "eu-west-2", "t3.medium", "running");
    bake.name = "jarvis4-bake".into();
    let aws = FakeAws {
        inv: AwsInventory {
            instances: vec![aaa, bbb, bake],
            ..Default::default()
        },
        billed: 1.5,
        calls: AtomicUsize::new(0),
    };
    let t0 = at(2026, 11, 4, 0, 0);
    r.budget_tick(Some(&aws), t0, 50.0, 45.0).expect("tick");
    let v = budget_view(&r);
    let ap = &v["aws"];
    assert!(
        aws.calls.load(Ordering::SeqCst) == 1
            && ap["billedUsd"] == 1.5
            && v["spentUsd"] == 1.5
            && ap["running"] == 3
            && v["running"] == 3
            && ap["account"] == "795109470764",
        "{v}"
    );
    let o = ap["other"].as_array().cloned().unwrap_or_default();
    assert!(
        o.len() == 1 && o[0]["id"] == "i-bake" && ap["owned"].as_array().map(Vec::len) == Some(0),
        "other {o:?}"
    );
    // Cost Explorer is read again only after AWS_BILLED_EVERY
    r.budget_tick(Some(&aws), t0.add(hours(1)), 50.0, 45.0)
        .expect("tick");
    assert_eq!(
        aws.calls.load(Ordering::SeqCst),
        1,
        "Cost Explorer asked every tick"
    );
    r.budget_tick(Some(&aws), t0.add(AWS_BILLED_EVERY + mins(1)), 50.0, 45.0)
        .expect("tick");
    assert_eq!(
        aws.calls.load(Ordering::SeqCst),
        2,
        "Cost Explorer not asked again"
    );
    // over the cap: free sessions pause (s2 is busy), the stranger is named
    r.st.do_(|d| {
        if let Some(b) = d.budget.as_mut() {
            b.spent_usd = 50.0;
            b.aws_usd = 50.0;
        }
    });
    let (a, _) = r
        .budget_tick(Some(&aws), t0.add(AWS_BILLED_EVERY + mins(2)), 50.0, 45.0)
        .expect("tick");
    assert!(a.enforce && fx.paused() == "s1", "{a:?} {}", fx.paused());
    let dms = fx.dms();
    assert!(
        dms.len() == 1
            && dms[0].contains("Paused 1 running session(s): one")
            && dms[0].contains("i-bake"),
        "{dms:?}"
    );
    // next tick: s2 is free now and gets paused
    S2_BUSY.store(false, Ordering::SeqCst);
    PAUSED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    r.budget_tick(Some(&aws), t0.add(AWS_BILLED_EVERY + mins(3)), 50.0, 45.0)
        .expect("tick");
    assert_eq!(fx.paused(), "s1,s2");
    assert_eq!(fx.dms().len(), 2, "{:?}", fx.dms());
}

static AWS_URL: Mutex<String> = Mutex::new(String::new());

fn fake_ec2(_: &str) -> String {
    format!("{}/", AWS_URL.lock().unwrap_or_else(|e| e.into_inner()))
}

fn fake_s3(_: &str, _: &str) -> String {
    fake_ec2("")
}

/// the real reader against a fake AWS: every call signed, EC2's XML and Cost Explorer's JSON read, the account filter set
#[test]
fn aws_cost_api() {
    let _g = serial();
    let ce_body: Arc<Mutex<Value>> = Arc::default();
    let unsigned: Arc<Mutex<Vec<String>>> = Arc::default();
    let (cb, un) = (ce_body.clone(), unsigned.clone());
    let srv = TestServer::handler(move |w, req| {
        if !req
            .header("Authorization")
            .starts_with("AWS4-HMAC-SHA256 Credential=AKID/")
        {
            un.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(req.path.clone());
        }
        let b = req.read_body(1 << 20);
        let query: BTreeMap<String, String> = url::form_urlencoded::parse(req.raw_query.as_bytes())
            .into_owned()
            .collect();
        if req.method == "GET" && query.get("list-type").map(String::as_str) == Some("2") {
            // S3 ListObjectsV2, two pages
            if !req
                .header("Authorization")
                .contains("/eu-central-1/s3/aws4_request")
            {
                un.lock().unwrap_or_else(|e| e.into_inner()).push(format!(
                    "S3 signed for the wrong scope: {}",
                    req.header("Authorization")
                ));
            }
            match query.get("continuation-token").map(String::as_str) {
                None => w.write_str("<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>t+2/=</NextContinuationToken><Contents><Size>4000000000</Size></Contents><Contents><Size>1000</Size></Contents></ListBucketResult>"),
                Some("t+2/=") => w.write_str("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Size>2000000000</Size></Contents></ListBucketResult>"),
                Some(_) => {
                    w.write_header(400);
                    0
                }
            };
            return;
        }
        if req.header("X-Amz-Target") == "AWSInsightsIndexService.GetCostAndUsage" {
            *cb.lock().unwrap_or_else(|e| e.into_inner()) =
                serde_json::from_slice(&b).unwrap_or_default();
            w.write_str(r#"{"ResultsByTime":[{"Total":{"UnblendedCost":{"Amount":"1.4201","Unit":"USD"}}}]}"#);
            return;
        }
        let q: BTreeMap<String, String> = url::form_urlencoded::parse(&b).into_owned().collect();
        let get = |k: &str| q.get(k).cloned().unwrap_or_default();
        match get("Action").as_str() {
            "GetCallerIdentity" => w.write_str("<GetCallerIdentityResponse><GetCallerIdentityResult><Account>795109470764</Account></GetCallerIdentityResult></GetCallerIdentityResponse>"),
            "DescribeInstances" => w.write_str("<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-1</instanceId><instanceType>t3.medium</instanceType><instanceState><name>running</name></instanceState><ipAddress>1.2.3.4</ipAddress><tagSet><item><key>jarvis4_source</key><value>source-x</value></item></tagSet></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"),
            "DescribeVolumes" => {
                if get("NextToken").is_empty() {
                    w.write_str("<DescribeVolumesResponse><volumeSet><item><volumeId>vol-1</volumeId><size>30</size><status>in-use</status></item></volumeSet><nextToken>p2</nextToken></DescribeVolumesResponse>")
                } else {
                    w.write_str("<DescribeVolumesResponse><volumeSet><item><volumeId>vol-2</volumeId><size>10</size><status>available</status></item></volumeSet></DescribeVolumesResponse>")
                }
            }
            "DescribeSnapshots" => w.write_str("<DescribeSnapshotsResponse><snapshotSet><item><snapshotId>snap-1</snapshotId><volumeSize>20</volumeSize><status>completed</status><fullSnapshotSizeInBytes>19121831936</fullSnapshotSizeInBytes></item></snapshotSet></DescribeSnapshotsResponse>"),
            "DescribeAddresses" => w.write_str("<DescribeAddressesResponse><addressesSet/></DescribeAddressesResponse>"),
            _ => {
                w.write_header(400);
                0
            }
        };
    });
    *AWS_URL.lock().unwrap_or_else(|e| e.into_inner()) = srv.url.clone();
    let mut a = AwsCostApi::new("AKID", "secret");
    a.ec2 = fake_ec2;
    a.sts = format!("{}/", srv.url);
    a.ce = format!("{}/", srv.url);
    a.s3 = fake_s3;
    a.buckets = aws_budget_buckets("eu-central-1/jarvis4-fabric-images, bad");
    let (inv, err) = a.inventory(GoTime::now());
    assert!(err.is_none(), "{err:?}");
    assert!(
        inv.buckets.len() == 1
            && inv.buckets[0].name == "jarvis4-fabric-images"
            && inv.buckets[0].bytes == 6000001000,
        "buckets {:?}",
        inv.buckets
    );
    let n = aws_list_regions().len();
    assert!(
        inv.instances.len() == n
            && inv.instances[0].source == "source-x"
            && inv.instances[0].public_ip == "1.2.3.4"
            && inv.volumes.len() == 2 * n
            && inv.snapshots.len() == n
            && inv.snapshots[0].bytes == 19121831936,
        "{inv:?}"
    );
    let (usd, acct) = a.billed("2026-11");
    assert!(
        usd.as_ref().ok() == Some(&1.4201) && acct == "795109470764",
        "{usd:?} {acct}"
    );
    let b = serde_json::to_string(&*ce_body.lock().unwrap_or_else(|e| e.into_inner()))
        .unwrap_or_default();
    assert!(
        b.contains(r#""LINKED_ACCOUNT","Values":["795109470764"]"#)
            || b.contains(r#""Values":["795109470764"]"#),
        "{b}"
    );
    assert!(
        b.contains(r#""Start":"2026-11-01""#) && b.contains(r#""End":"2026-12-01""#),
        "{b}"
    );
    assert!(
        unsigned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty(),
        "unsigned calls"
    );
}

/// GitHub's runs, as the fake answers them
static RUNS: Mutex<BTreeMap<String, (String, String, String)>> = Mutex::new(BTreeMap::new());
static RUN_CALLS: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

fn fake_run(id: &str) -> Result<GhRun> {
    *RUN_CALLS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(id.into())
        .or_default() += 1;
    match RUNS.lock().unwrap_or_else(|e| e.into_inner()).get(id) {
        Some((name, status, conclusion)) => Ok(GhRun {
            name: name.clone(),
            status: status.clone(),
            conclusion: conclusion.clone(),
        }),
        None => Err(anyhow!("GitHub answered 404")),
    }
}

fn set_run(id: &str, status: &str, conclusion: &str) {
    RUNS.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.into(), ("aws".into(), status.into(), conclusion.into()));
}

/// an instance a workflow run owns is listed as that run's while the run is at work, and is a warning again (naming the
/// run) once the run is over; no tag, an unknown kind and a run GitHub can't show are warnings
#[test]
fn aws_instance_owners() {
    let _g = serial();
    let t = new_test_router();
    let r = t.arc();
    // run ids of this test's own: a finished run is remembered for the process
    set_run("907", "in_progress", "");
    set_run("908", "completed", "success");
    *GITHUB_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some(fake_run);
    struct Undo;
    impl Drop for Undo {
        fn drop(&mut self) {
            *GITHUB_RUN.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }
    let _undo = Undo;
    let tagged = |id: &str, state: &str, name: &str, owner: &str| {
        let mut i = inst(id, "eu-west-2", "t3.large", state);
        i.name = name.into();
        i.owner = owner.into();
        i
    };
    let aws = FakeAws {
        inv: AwsInventory {
            instances: vec![
                tagged("i-1", "running", "jarvis4-bake", "github-run:907"),
                tagged("i-2", "running", "jarvis4-bake-test", "github-run:907"),
                tagged("i-3", "stopped", "jarvis4-bake", "github-run:908"),
                tagged("i-4", "running", "by hand", ""),
                tagged("i-5", "running", "", "github-run:909"),
                tagged("i-6", "running", "", "someone"),
                tagged("i-7", "terminated", "", "github-run:910"),
            ],
            ..Default::default()
        },
        billed: 0.0,
        calls: AtomicUsize::new(0),
    };
    let rows = |now: GoTime| -> (BTreeMap<String, String>, BTreeMap<String, String>) {
        r.budget_tick(Some(&aws), now, 50.0, 45.0).expect("tick");
        let ap = budget_view(&r)["aws"].clone();
        let of = |k: &str| -> BTreeMap<String, String> {
            ap[k]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|o| {
                    (
                        o["id"].as_str().unwrap_or("").to_string(),
                        o["owner"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect()
        };
        (of("owned"), of("other"))
    };
    let calls = |id: &str| {
        RUN_CALLS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .copied()
            .unwrap_or(0)
    };
    let t0 = at(2026, 11, 12, 9, 0);
    let (owned, other) = rows(t0);
    assert!(
        owned.len() == 2
            && owned["i-1"] == "workflow aws, run 907 (in progress)"
            && owned["i-2"] == owned["i-1"],
        "owned {owned:?}"
    );
    assert!(
        other.len() == 4
            && other["i-3"] == "left by workflow aws, run 908 (success)"
            && other["i-4"].is_empty()
            && other["i-5"] == "workflow run 909 (not checked: GitHub answered 404)"
            && other["i-6"] == "owner tag someone (a kind the router doesn't know)",
        "other {other:?}"
    );
    assert!(calls("907") == 1 && calls("910") == 0, "calls");
    // the run ends and leaves its builder: a warning now; the finished run 908 is not asked for again
    set_run("907", "completed", "failure");
    let (owned, other) = rows(t0.add(mins(2)));
    assert!(
        owned.is_empty() && other["i-1"] == "left by workflow aws, run 907 (failure)",
        "owned {owned:?} other {other:?}"
    );
    assert!(
        calls("907") == 2 && calls("908") == 1,
        "calls 907 {} 908 {}",
        calls("907"),
        calls("908")
    );
}
