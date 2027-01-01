use super::*;
use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
choices!(
    Epoch,
    Unix = "unix",
    Ms = "ms",
    Us = "us",
    Ns = "ns",
    Iso = "iso8601",
    Rfc = "rfc3339",
    Filetime = "filetime",
    Gps = "gps",
    Julian = "julian"
);
const S: i128 = 1_000_000_000;
const GPS: i128 = 315964800 * S;
const FT: i128 = 11644473600 * S;
const DAY: i128 = 86400 * S;
const JD: i128 = 2440587 * DAY + DAY / 2;
const LEAPS: [i128; 18] = [
    362793600, 394329600, 425865600, 489024000, 567993600, 631152000, 662688000, 709948800,
    741484800, 773020800, 820454400, 867715200, 915148800, 1136073600, 1230768000, 1341100800,
    1435708800, 1483228800,
];
fn gps(n: i128) -> i128 {
    n - GPS + S * LEAPS.partition_point(|&t| t * S <= n) as i128
}
fn decimal(s: &str, scale: i128) -> Result<i128> {
    let t = s.strip_prefix(['-', '+']).unwrap_or(s);
    let (i, f) = t.split_once('.').unwrap_or((t, ""));
    if i.is_empty() || f.len() > 18 || !i.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit()) {
        return Err(invalid("decimal"));
    }
    let base = 10i128.pow(f.len() as u32);
    let frac = if f.is_empty() {
        0
    } else {
        f.parse::<i128>().map_err(invalid)?
    };
    let x = i
        .parse::<i128>()
        .map_err(invalid)?
        .checked_mul(scale)
        .and_then(|n| n.checked_add((frac * scale + base / 2) / base))
        .filter(|&n| n < 10i128.pow(23))
        .ok_or_else(|| invalid("timestamp range"))?;
    Ok(if s.starts_with('-') { -x } else { x })
}
fn fmt(n: i128, scale: i128) -> String {
    let a = n.abs();
    let f = ((a % scale) * 10i128.pow(15) + scale / 2) / scale;
    let s = format!("{}{}.{:015}", if n < 0 { "-" } else { "" }, a / scale, f);
    s.trim_end_matches('0').trim_end_matches('.').into()
}
#[derive(Debug, Serialize)]
pub struct Timestamp {
    pub original: String,
    pub from: Epoch,
    pub utc: String,
    pub to: Epoch,
    pub value: String,
    pub uncertainty: &'static str,
}
pub fn timestamp(s: &str, from: Epoch, to: Epoch) -> Result<Timestamp> {
    use Epoch::*;
    let n = match from {
        Unix => decimal(s, S)?,
        Ms => decimal(s, 1_000_000)?,
        Us => decimal(s, 1000)?,
        Ns => decimal(s, 1)?,
        Julian => decimal(s, DAY)? - JD,
        Filetime => s.parse::<u64>().map_err(invalid)? as i128 * 100 - FT,
        Gps => {
            let x = decimal(s, S)?;
            let mut n = x + GPS;
            for _ in 0..20 {
                n += x - gps(n)
            }
            if gps(n) != x {
                return Err(invalid("GPS leap second not representable"));
            }
            n
        }
        Iso | Rfc => {
            let t = match DateTime::parse_from_rfc3339(s) {
                Ok(t) => t.to_utc(),
                Err(_) if from == Iso => NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
                    .or_else(|_| {
                        NaiveDate::parse_from_str(s, "%Y-%m-%d")
                            .map(|d| d.and_time(chrono::NaiveTime::MIN))
                    })
                    .map_err(invalid)?
                    .and_utc(),
                Err(e) => return Err(invalid(e)),
            };
            if t.timestamp_subsec_nanos() >= 1_000_000_000 {
                return Err(invalid("leap second"));
            }
            t.timestamp() as i128 * S + t.timestamp_subsec_nanos() as i128
        }
    };
    let t = DateTime::<Utc>::from_timestamp(
        i64::try_from(n.div_euclid(S)).map_err(invalid)?,
        n.rem_euclid(S) as u32,
    )
    .ok_or_else(|| invalid("calendar range"))?;
    let utc = t.to_rfc3339_opts(SecondsFormat::AutoSi, true);
    let value = match to {
        Unix => fmt(n, S),
        Ms => fmt(n, 1_000_000),
        Us => fmt(n, 1000),
        Ns => n.to_string(),
        Iso | Rfc => utc.clone(),
        Julian => fmt(n + JD, DAY),
        Gps => fmt(gps(n), S),
        Filetime => {
            if (n + FT) % 100 != 0 {
                return Err(invalid("FILETIME requires 100 ns alignment"));
            }
            u64::try_from((n + FT) / 100).map_err(invalid)?.to_string()
        }
    };
    Ok(Timestamp {
        original: s.into(),
        from,
        utc,
        to,
        value,
        uncertainty: "UTC; no leap-second labels; GPS table through 2017-01-01; decimal inputs rounded to ns",
    })
}
#[test]
fn epochs() {
    use Epoch::*;
    for (e, s) in [
        (Unix, "0"),
        (Ms, "0"),
        (Us, "0"),
        (Ns, "0"),
        (Filetime, "116444736000000000"),
        (Julian, "2440587.5"),
        (Gps, "-315964800"),
        (Iso, "1970-01-01"),
        (Rfc, "1970-01-01T01:00:00+01:00"),
    ] {
        assert_eq!(timestamp(s, e, Ns).unwrap().value, "0");
        for n in [-12345678900i64, 0, 1700000000000000100] {
            let a = timestamp(&n.to_string(), Ns, e).unwrap();
            assert_eq!(timestamp(&a.value, e, Ns).unwrap().value, n.to_string())
        }
    }
    assert_eq!(
        timestamp("2017-01-01", Iso, Gps).unwrap().value,
        "1167264018"
    );
    assert!(timestamp("1167264017", Gps, Unix).is_err());
    assert!(timestamp("-1", Ns, Filetime).is_err())
}
