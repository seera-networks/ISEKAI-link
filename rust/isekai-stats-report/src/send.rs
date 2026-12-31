//! Sending the finished days (`docs/usage_stats_plan.md` §4.3, §4.4, §5).
//!
//! **What the server answers decides what happens to a day** (plan §4.3, as
//! ISEKAI-link-server #364 settled it):
//! - `200`: stored, or stored before. The day is done.
//! - `400` or `413`: refused for what it holds. Sending it again would only be
//!   refused again, so the day is dropped, and a line says so.
//! - anything else (`503` with `Retry-After`, another 5xx, a 4xx that is not
//!   about the report, no answer at all): kept, to be sent again with the same
//!   `report_id`, not before the server's `Retry-After` -- or, when it gave
//!   none, an hour on, so a server that is not taking reports is not asked on
//!   every run.
//!
//! **A connection of its own, every time** (§5.1). The transport is made for
//! this and dropped after it, and nothing it carries has a token or a
//! signature (§5.2): the server refuses a report that does.

use isekai_p2p_core::proxy::ControlPlaneTransport;
use serde::Serialize;
use time::{Date, OffsetDateTime};

use crate::counts::Counts;
use crate::local::{Day, Local, Pending};

/// Where reports go on the control plane.
pub const PATH: &str = "/v1/stats";

/// The report format.
pub const SCHEMA: u64 = 1;

/// How long to leave the server alone after a failure it gave no
/// `Retry-After` for.
pub const PAUSE_AFTER_FAILURE: i64 = 3600;

/// How long one report may take to be answered, connecting included.
pub const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// The longest `Retry-After` obeyed. The server sends at most an hour; a
/// larger one is a mistake, and a day is only taken for a week.
const LONGEST_WAIT: i64 = 6 * 3600;

/// One report, as sent (§4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u64,
    pub report_id: String,
    pub period: String,
    pub app: String,
    pub version: String,
    pub os: &'static str,
    pub arch: &'static str,
    pub groups: Counts,
}

/// What a report says about where it came from, besides its counts.
#[derive(Debug, Clone)]
pub struct Sender {
    /// The application, as the server knows it: `portal-client`, ...
    pub app: String,
    /// Its version, `MAJOR.MINOR.PATCH`.
    pub version: String,
}

impl Sender {
    pub fn new(app: &str, version: &str) -> Self {
        Self {
            app: app.to_owned(),
            version: version.to_owned(),
        }
    }

    /// The report for `period`'s `day`.
    pub fn report(&self, period: &str, day: &Day) -> Report {
        Report {
            schema: SCHEMA,
            report_id: day.report_id.clone(),
            period: period.to_owned(),
            app: self.app.clone(),
            version: self.version.clone(),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            groups: day.groups.without_zeros(),
        }
    }

    /// The reports due at `today`: every finished day, oldest first. Today's
    /// is still being counted, and is sent once the day ends (§4.4).
    pub fn due(&self, pending: &Pending, today: Date) -> Vec<Report> {
        let today = crate::local::day(today);
        pending
            .days
            .iter()
            .filter(|(period, day)| period.as_str() < today.as_str() && !day.groups.is_empty())
            .map(|(period, day)| self.report(period, day))
            .collect()
    }
}

/// What became of one report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Taken (or taken before).
    Sent,
    /// Refused for what it holds; not to be sent again.
    Refused { status: u16, detail: String },
    /// Not taken now; to be sent again, after `wait` seconds.
    Later { wait: i64, why: String },
}

/// Sends one report on `transport`.
pub async fn send<T: ControlPlaneTransport>(transport: &T, report: &Report) -> Outcome {
    let body = match serde_json::to_vec(report) {
        Ok(body) => body,
        Err(e) => {
            return Outcome::Refused {
                status: 0,
                detail: format!("could not be written: {e}"),
            };
        }
    };
    let headers = [("content-type".to_owned(), "application/json".to_owned())];
    // **Bounded**, because the transport is not: a control plane that takes
    // the connection and never answers would otherwise hold the round -- and
    // with it a long run's flushing -- for good.
    let answer = tokio::time::timeout(ANSWER_WITHIN, transport.send("POST", PATH, &headers, body))
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer within {ANSWER_WITHIN:?}")));
    match answer {
        Err(e) => Outcome::Later {
            wait: PAUSE_AFTER_FAILURE,
            why: format!("{e:#}"),
        },
        Ok(response) => {
            let detail = || {
                serde_json::from_slice::<serde_json::Value>(&response.body)
                    .ok()
                    .and_then(|v| v.get("detail").and_then(|d| d.as_str()).map(str::to_owned))
                    .unwrap_or_default()
            };
            match response.status {
                200..=299 => Outcome::Sent,
                400 | 413 => Outcome::Refused {
                    status: response.status,
                    detail: detail(),
                },
                status => {
                    let wait = response
                        .headers
                        .iter()
                        .find(|(name, _)| name == "retry-after")
                        .and_then(|(_, value)| value.trim().parse::<i64>().ok())
                        .map_or(PAUSE_AFTER_FAILURE, |s| s.clamp(1, LONGEST_WAIT));
                    Outcome::Later {
                        wait,
                        why: format!("{status} {}", detail()),
                    }
                }
            }
        }
    }
}

/// What one round of sending did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Round {
    pub sent: usize,
    pub refused: usize,
    /// Why the round stopped early, if it did.
    pub stopped: Option<String>,
}

/// Sends every finished day of `local`'s, oldest first, on a transport from
/// `connect`, made only if there is something to send. Stops at the first day
/// not taken, leaving it and the rest for later. Does nothing before the
/// pending file's `not_before` -- **unless that pause was written for
/// another destination** (#559): `to` names where `connect` goes, and a pause
/// is kept with the `to` it was for. An empty `to` (the CLIs, the phones: one
/// destination for the run) pauses, and is paused by, every pause.
///
/// The lock is not held while sending -- a report may take seconds, and other
/// runs must not wait on it. What is sent is decided first; each answer is
/// then written back on its own, by `report_id`, so a day another run added
/// to meanwhile is not taken out unless what was sent is all it holds.
pub async fn send_due<T, F>(
    local: &Local,
    sender: &Sender,
    to: &str,
    connect: F,
) -> anyhow::Result<Round>
where
    T: ControlPlaneTransport,
    F: FnOnce() -> anyhow::Result<T>,
{
    let now = OffsetDateTime::now_utc();
    let today = now.date();
    let due = local.update_pending(today, |pending| {
        let paused_here = match (&pending.paused_for, to) {
            (Some(for_), to) if !to.is_empty() => for_ == to,
            _ => true,
        };
        if paused_here && pending.not_before.is_some_and(|t| t > now.unix_timestamp()) {
            return Vec::new();
        }
        sender.due(pending, today)
    })?;
    let mut round = Round::default();
    if due.is_empty() {
        return Ok(round);
    }
    let transport = match connect() {
        Ok(t) => t,
        Err(e) => {
            pause(local, today, now, PAUSE_AFTER_FAILURE, to)?;
            round.stopped = Some(format!("{e:#}"));
            return Ok(round);
        }
    };
    for report in due {
        let outcome = send(&transport, &report).await;
        match &outcome {
            Outcome::Sent => round.sent += 1,
            Outcome::Refused { status, detail } => {
                round.refused += 1;
                tracing::warn!(
                    period = report.period,
                    status,
                    detail,
                    "the usage statistics server refused a day's report; it is dropped"
                );
            }
            Outcome::Later { wait, why } => {
                pause(local, today, now, *wait, to)?;
                round.stopped = Some(why.clone());
                return Ok(round);
            }
        }
        settle(local, today, &report)?;
    }
    Ok(round)
}

/// Takes `report`'s day out, unless more was counted for it since.
fn settle(local: &Local, today: Date, report: &Report) -> anyhow::Result<()> {
    local.update_pending(today, |pending| {
        if let Some(day) = pending.days.get_mut(&report.period)
            && day.report_id == report.report_id
        {
            let left = day.groups.without_zeros().since(&report.groups);
            if left.is_empty() {
                pending.days.remove(&report.period);
            } else {
                // Counted after the report was read: a run that wrote late,
                // across midnight. A report of its own, with its own id, so it
                // is neither lost nor counted twice.
                day.groups = left;
                day.report_id = format!("{:032x}", rand::random::<u128>());
            }
        }
    })
}

fn pause(
    local: &Local,
    today: Date,
    now: OffsetDateTime,
    wait: i64,
    to: &str,
) -> anyhow::Result<()> {
    local.update_pending(today, |pending| {
        pending.not_before = Some(now.unix_timestamp() + wait);
        pending.paused_for = (!to.is_empty()).then(|| to.to_owned());
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use isekai_p2p_core::proxy::HttpResponse;
    use serde_json::json;
    use std::sync::Mutex;

    const TODAY: Date = time::macros::date!(2026 - 12 - 19);

    fn sender() -> Sender {
        Sender {
            app: "portal-client".into(),
            version: "0.11.0".into(),
        }
    }

    fn counts(v: serde_json::Value) -> Counts {
        serde_json::from_value(v).unwrap()
    }

    /// Method, path, headers and body.
    type Request = (String, String, Vec<(String, String)>, serde_json::Value);

    /// Answers each request with the next of `answers`, and keeps what it
    /// was sent.
    struct Server {
        answers: Mutex<Vec<anyhow::Result<HttpResponse>>>,
        got: Mutex<Vec<Request>>,
    }

    impl Server {
        fn answering(answers: Vec<anyhow::Result<HttpResponse>>) -> Self {
            Self {
                answers: Mutex::new(answers.into_iter().rev().collect()),
                got: Mutex::new(Vec::new()),
            }
        }
    }

    fn status(status: u16, headers: &[(&str, &str)]) -> anyhow::Result<HttpResponse> {
        Ok(HttpResponse {
            status,
            body: br#"{"detail":"because"}"#.to_vec(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        })
    }

    impl ControlPlaneTransport for &Server {
        async fn send(
            &self,
            method: &str,
            path: &str,
            headers: &[(String, String)],
            body: Vec<u8>,
        ) -> anyhow::Result<HttpResponse> {
            self.got.lock().unwrap().push((
                method.to_owned(),
                path.to_owned(),
                headers.to_vec(),
                serde_json::from_slice(&body).unwrap(),
            ));
            self.answers.lock().unwrap().pop().expect("an answer")
        }
    }

    #[test]
    fn a_report_is_written_as_the_server_reads_it() {
        let day = Day {
            report_id: "6f1c0a9e2b7d4c3f8e5a1b2c3d4e5f60".into(),
            groups: counts(json!({
                "connect": {
                    "attempted{role=\"initiator\"}": 12,
                    "established{role=\"initiator\"}": 0,
                    "time_to_established_ms{role=\"initiator\"}": { "le_250": 3, "le_1000": 0, "le_inf": 1 }
                }
            })),
        };
        let report = serde_json::to_value(sender().report("2026-12-16", &day)).unwrap();
        assert_eq!(
            report,
            json!({
                "schema": 1,
                "report_id": "6f1c0a9e2b7d4c3f8e5a1b2c3d4e5f60",
                "period": "2026-12-16",
                "app": "portal-client",
                "version": "0.11.0",
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "groups": {
                    "connect": {
                        "attempted{role=\"initiator\"}": 12,
                        "time_to_established_ms{role=\"initiator\"}": { "le_250": 3, "le_inf": 1 }
                    }
                }
            })
        );
    }

    #[test]
    fn only_finished_days_are_due_oldest_first() {
        let mut pending = Pending::default();
        for d in ["2026-12-19", "2026-12-17", "2026-12-18"] {
            pending.days.insert(
                d.into(),
                Day {
                    report_id: format!("{d:0>32}"),
                    groups: counts(json!({ "path": { "switched": 1 } })),
                },
            );
        }
        let periods: Vec<String> = sender()
            .due(&pending, TODAY)
            .into_iter()
            .map(|r| r.period)
            .collect();
        assert_eq!(periods, ["2026-12-17", "2026-12-18"]);
    }

    #[tokio::test]
    async fn each_answer_is_read_the_way_the_server_means_it() {
        let report = sender().report(
            "2026-12-18",
            &Day {
                report_id: "0".repeat(32),
                groups: counts(json!({ "path": { "switched": 1 } })),
            },
        );
        let server = Server::answering(vec![
            status(200, &[]),
            status(400, &[]),
            status(413, &[]),
            status(503, &[("retry-after", "42")]),
            status(503, &[]),
            status(404, &[]),
            Err(anyhow::anyhow!("no route")),
            status(503, &[("retry-after", "999999")]),
        ]);
        let s = &server;
        assert_eq!(send(&s, &report).await, Outcome::Sent);
        assert!(
            matches!(send(&s, &report).await, Outcome::Refused { status: 400, ref detail } if detail == "because")
        );
        assert!(matches!(
            send(&s, &report).await,
            Outcome::Refused { status: 413, .. }
        ));
        assert!(matches!(
            send(&s, &report).await,
            Outcome::Later { wait: 42, .. }
        ));
        // No Retry-After, a 4xx that is not about the report (the route not
        // there yet), no answer at all: kept, and the server left alone a while.
        for _ in 0..3 {
            assert!(matches!(
                send(&s, &report).await,
                Outcome::Later {
                    wait: PAUSE_AFTER_FAILURE,
                    ..
                }
            ));
        }
        assert!(matches!(
            send(&s, &report).await,
            Outcome::Later {
                wait: LONGEST_WAIT,
                ..
            }
        ));

        let got = server.got.lock().unwrap();
        let (method, path, headers, body) = &got[0];
        assert_eq!((method.as_str(), path.as_str()), ("POST", PATH));
        // **No credentials, only the content type.**
        assert_eq!(
            headers,
            &[("content-type".to_owned(), "application/json".to_owned())]
        );
        assert_eq!(body["report_id"], "0".repeat(32));
    }

    /// A transport that takes the request and never answers.
    struct Silent;
    impl ControlPlaneTransport for Silent {
        async fn send(
            &self,
            _: &str,
            _: &str,
            _: &[(String, String)],
            _: Vec<u8>,
        ) -> anyhow::Result<HttpResponse> {
            std::future::pending().await
        }
    }

    /// **A server that never answers does not hold the round**: the report
    /// is kept for later, as for no answer at all.
    #[tokio::test(start_paused = true)]
    async fn a_silent_server_is_given_up_on() {
        let report = sender().report(
            "2026-12-18",
            &Day {
                report_id: "0".repeat(32),
                groups: counts(json!({ "path": { "switched": 1 } })),
            },
        );
        assert!(matches!(
            send(&Silent, &report).await,
            Outcome::Later {
                wait: PAUSE_AFTER_FAILURE,
                ..
            }
        ));
    }

    fn with_days(local: &Local, days: &[&str]) {
        local.share(isekai_privacy::Language::English).unwrap();
        for d in days {
            let date =
                time::Date::parse(d, time::macros::format_description!("[year]-[month]-[day]"))
                    .unwrap();
            local
                .record(&counts(json!({ "path": { "switched": 1 } })), date)
                .unwrap();
        }
    }

    #[tokio::test]
    async fn a_round_sends_finished_days_and_stops_at_the_first_not_taken() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        let today = OffsetDateTime::now_utc().date();
        let ago = |n| crate::local::day(today - time::Duration::days(n));
        let (d3, d2, d1, d0) = (ago(3), ago(2), ago(1), ago(0));
        with_days(&local, &[&d3, &d2, &d1, &d0]);

        let server = Server::answering(vec![
            status(200, &[]),
            status(400, &[]),
            status(503, &[("retry-after", "60")]),
        ]);
        let round = send_due(&local, &sender(), "", || Ok(&server))
            .await
            .unwrap();
        assert_eq!(round.sent, 1);
        assert_eq!(round.refused, 1);
        assert!(round.stopped.is_some());
        let pending = local.pending().unwrap();
        // The one taken and the one refused are gone; the one not taken and
        // today's stay.
        let left: Vec<&String> = pending.days.keys().collect();
        assert_eq!(left, [&d1, &d0]);
        let not_before = pending.not_before.expect("paused");
        assert!(not_before > OffsetDateTime::now_utc().unix_timestamp() + 50);

        // Paused: nothing is sent, and no connection is made.
        let round = send_due(&local, &sender(), "", || -> anyhow::Result<&Server> {
            panic!("connected while paused")
        })
        .await
        .unwrap();
        assert_eq!(round, Round::default());
    }

    /// **A pause holds only the destination it was written for** (#559):
    /// another Proxy is tried at once, the same one waits, and a run with one
    /// destination for good (`to` empty) waits for every pause.
    #[tokio::test]
    async fn a_pause_holds_only_its_own_destination() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "camera-server");
        let today = OffsetDateTime::now_utc().date();
        let yesterday = crate::local::day(today - time::Duration::days(1));
        with_days(&local, &[&yesterday]);

        let round = send_due(
            &local,
            &sender(),
            "https://a.example",
            || -> anyhow::Result<&Server> { anyhow::bail!("no server at a") },
        )
        .await
        .unwrap();
        assert!(round.stopped.is_some());
        let pending = local.pending().unwrap();
        assert!(pending.not_before.is_some());
        assert_eq!(pending.paused_for.as_deref(), Some("https://a.example"));

        for to in ["https://a.example", ""] {
            let round = send_due(&local, &sender(), to, || -> anyhow::Result<&Server> {
                panic!("connected to {to:?} while paused")
            })
            .await
            .unwrap();
            assert_eq!(round, Round::default());
        }
        let server = Server::answering(vec![status(200, &[])]);
        let round = send_due(&local, &sender(), "https://b.example", || Ok(&server))
            .await
            .unwrap();
        assert_eq!(round.sent, 1);
    }

    #[tokio::test]
    async fn nothing_due_means_no_connection() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        with_days(
            &local,
            &[&crate::local::day(OffsetDateTime::now_utc().date())],
        );
        let round = send_due(&local, &sender(), "", || -> anyhow::Result<&Server> {
            panic!("connected with nothing to send")
        })
        .await
        .unwrap();
        assert_eq!(round, Round::default());
    }

    /// **Counted while the report was on its way**: what was sent is taken
    /// out, and the rest becomes a report of its own.
    #[test]
    fn what_was_counted_while_sending_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        with_days(&local, &["2026-12-18"]);
        let report = sender().due(&local.pending().unwrap(), TODAY).remove(0);
        with_days(&local, &["2026-12-18"]);
        settle(&local, TODAY, &report).unwrap();
        let day = &local.pending().unwrap().days["2026-12-18"];
        assert_eq!(day.groups, counts(json!({ "path": { "switched": 1 } })));
        assert_ne!(day.report_id, report.report_id);
    }
}
