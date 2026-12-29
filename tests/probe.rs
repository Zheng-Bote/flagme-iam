use flagme_iam::probe::statuses;
use service_core::db::DbError;
use service_core::health::Serving;

#[test]
fn health_entries_follow_the_cause() {
    let cases = [
        (Ok(()), Serving::Serving, Serving::Serving),
        (
            Err(DbError::Timeout),
            Serving::NotServing,
            Serving::NotServing,
        ),
        (Err(DbError::Tls), Serving::NotServing, Serving::NotServing),
        (
            Err(DbError::from_sqlstate(Some("42P01"))),
            Serving::NotServing,
            Serving::Serving,
        ),
        (
            Err(DbError::from_sqlstate(Some("28P01"))),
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
