use super::*;
use mgrs_convert::{LatLon, Mgrs, Precision, UtmUps};
choices!(
    Grid,
    Decimal = "decimal",
    Dms = "dms",
    Utm = "utm",
    MgrsCode = "mgrs",
    Geohash = "geohash",
    Plus = "plus"
);
fn number(s: &str) -> Result<f64> {
    s.parse::<f64>().map_err(invalid).and_then(|n| {
        if n.is_finite() {
            Ok(n)
        } else {
            Err(invalid("nonfinite coordinate"))
        }
    })
}
fn angle(s: &str, positive: char, negative: char) -> Result<f64> {
    let s = s.trim();
    let sign = if s.ends_with(positive) {
        1.
    } else if s.ends_with(negative) {
        -1.
    } else {
        return Err(invalid("DMS hemisphere"));
    };
    let v = s[..s.len() - 1]
        .split(['°', '\'', '"', '′', '″', ':', ' '])
        .filter(|x| !x.is_empty())
        .map(number)
        .collect::<Result<Vec<_>>>()?;
    if let [d, m, s] = v[..]
        && d >= 0.
        && d.fract() == 0.
        && (0.0..60.).contains(&m)
        && m.fract() == 0.
        && (0.0..60.).contains(&s)
    {
        return Ok(sign * (d + m / 60. + s / 3600.));
    }
    Err(invalid("DMS"))
}
fn dms(x: f64, pos: char, neg: char) -> String {
    let u = (x.abs() * 3_600_000_000.).round() as u64;
    format!(
        "{}°{}'{}.{:06}\"{}",
        u / 3600000000,
        u / 60000000 % 60,
        u / 1000000 % 60,
        u % 1000000,
        if x.is_sign_negative() { neg } else { pos }
    )
}
#[derive(Debug, Serialize)]
pub struct Coordinate {
    pub latitude: f64,
    pub longitude: f64,
    pub to: Grid,
    pub value: String,
    pub uncertainty: &'static str,
}
pub fn coordinate(s: &str, from: Grid, to: Grid) -> Result<Coordinate> {
    use Grid::*;
    if s.len() > 256 || s.is_empty() || (!s.is_ascii() && from != Dms) {
        return Err(invalid("coordinate syntax"));
    }
    let (lat, lon) = match from {
        Decimal | Dms => {
            let (a, b) = s
                .split_once(',')
                .ok_or_else(|| invalid("latitude,longitude"))?;
            if from == Dms {
                (angle(a, 'N', 'S')?, angle(b, 'E', 'W')?)
            } else {
                (number(a.trim())?, number(b.trim())?)
            }
        }
        Utm => {
            let v = s.split_whitespace().collect::<Vec<_>>();
            let [z, h, x, y] = v[..] else {
                return Err(invalid("zone N|S easting northing"));
            };
            if !matches!(h, "N" | "S") {
                return Err(invalid("hemisphere"));
            }
            let p = UtmUps::utm(
                z.parse().map_err(invalid)?,
                h == "N",
                number(x)?,
                number(y)?,
            )
            .map_err(invalid)?
            .to_latlon();
            (p.lat(), p.lon())
        }
        MgrsCode => {
            let p = s.parse::<Mgrs>().map_err(invalid)?.to_latlon();
            (p.lat(), p.lon())
        }
        Geohash => {
            if s.len() > 12 {
                return Err(invalid("geohash length"));
            }
            let (p, _, _) = geohash::decode(s).map_err(invalid)?;
            (p.y, p.x)
        }
        Plus => {
            if s.len() > 16 {
                return Err(invalid("plus code"));
            }
            let p = openlocationcode::decode(s).map_err(invalid)?;
            (p.latitude_center, p.longitude_center)
        }
    };
    if !(-90.0..=90.).contains(&lat) || !(-180.0..=180.).contains(&lon) {
        return Err(invalid("WGS84 range"));
    }
    let ll = LatLon::new(lat, lon).map_err(invalid)?;
    let value = match to {
        Decimal => format!("{lat},{lon}"),
        Dms => format!("{},{}", dms(lat, 'N', 'S'), dms(lon, 'E', 'W')),
        Utm => {
            let u = ll.to_utmups();
            if u.zone() == 0 {
                return Err(invalid("outside UTM"));
            }
            format!(
                "{} {} {:.4} {:.4}",
                u.zone(),
                if u.is_north() { "N" } else { "S" },
                u.easting(),
                u.northing()
            )
        }
        MgrsCode => ll.to_mgrs(Precision::new(5).map_err(invalid)?).to_string(),
        Geohash => geohash::encode(geohash::Coord { x: lon, y: lat }, 12).map_err(invalid)?,
        Plus => openlocationcode::encode(lat, lon, 11).map_err(invalid)?,
    };
    Ok(Coordinate {
        latitude: lat,
        longitude: lon,
        to,
        value,
        uncertainty: "WGS84; cell codes represent areas, decoded at center",
    })
}
#[test]
fn grids() {
    use Grid::*;
    for g in [Dms, Utm, MgrsCode, Geohash, Plus] {
        for (lat, lon) in [(48.8582, 2.2945), (-33.8688, 151.2093), (0., 0.)] {
            let a = coordinate(&format!("{lat},{lon}"), Decimal, g).unwrap();
            let b = coordinate(&a.value, g, Decimal).unwrap();
            assert!(
                (b.latitude - lat).abs() < 0.00003 && (b.longitude - lon).abs() < 0.00003,
                "{a:?} {b:?}"
            )
        }
    }
    assert!(coordinate("91,180", Decimal, Utm).is_err());
    assert!(
        coordinate("48.8582,2.2945", Decimal, MgrsCode)
            .unwrap()
            .value
            .starts_with("31U")
    )
}
