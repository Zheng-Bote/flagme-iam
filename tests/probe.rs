use flagme_iam::probe::{ProbeError, statuses};
use service_core::health::Serving;

#[test]
fn health_entries_follow_the_cause() {
    let cases = [
        (Ok(()), Serving::Serving, Serving::Serving),
        (
            Err(ProbeError::Timeout),
            Serving::NotServing,
            Serving::NotServing,
        ),
        (
            Err(ProbeError::Tls),
            Serving::NotServing,
            Serving::NotServing,
        ),
        (
            Err(ProbeError::from_sqlstate(Some("42P01"))),
            Serving::NotServing,
            Serving::Serving,
        ),
        (
            Err(ProbeError::from_sqlstate(Some("28P01"))),
            Serving::NotServing,
            Serving::NotServing,
        ),
    ];
    for (result, overall, db) in cases {
        let (got_overall, got_db) = statuses(&result);
        assert_eq!(got_overall as i32, overall as i32, "{result:?}");
        assert_eq!(got_db as i32, db as i32, "{result:?}");
    }
}
