//! Deterministic conversions. Typed formats double as wire names in recipes.
use crate::{Error, Result, bounded, invalid};
use serde::{Deserialize, Serialize};
use std::io::Read;
macro_rules! choices {($name:ident,$($variant:ident=$id:literal),+ $(,)?)=>{
 #[derive(Debug,Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]pub enum $name{$(#[serde(rename=$id)]$variant),+}
 impl std::str::FromStr for $name{type Err=Error;fn from_str(s:&str)->Result<Self>{match s{$($id=>Ok(Self::$variant),)+_=>Err(invalid(concat!("expected ", $($id," ",)+)))}}}
}}
mod time;
pub use time::*;
mod codec;
pub use codec::*;
mod geo;
pub use geo::*;
choices!(Data, Json = "json", Yaml = "yaml", Toml = "toml");
pub fn data(r: impl Read, from: Data, to: Data, sort: bool) -> Result<String> {
    let b = bounded(r, 4 << 20)?;
    // Windows' default stack is smaller than debug-mode recursive deserializers need.
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(move || convert_document(std::str::from_utf8(&b).map_err(invalid)?, from, to, sort))?
        .join()
        .map_err(|_| invalid("document parser failed"))?
}
fn normalize(v: &mut toml::Value) -> Result<()> {
    match v {
        toml::Value::Float(x) if !x.is_finite() => return Err(invalid("nonfinite TOML float")),
        toml::Value::Datetime(t) => *v = toml::Value::String(t.to_string()),
        toml::Value::Array(a) => {
            for x in a {
                normalize(x)?
            }
        }
        toml::Value::Table(t) => {
            for (_, x) in t {
                normalize(x)?
            }
        }
        _ => (),
    }
    Ok(())
}
fn convert_document(s: &str, from: Data, to: Data, sort: bool) -> Result<String> {
    let mut v: serde_json::Value = match from {
        Data::Json => serde_json::from_str(s)?,
        Data::Yaml => {
            let mut options = serde_saphyr::Options::default();
            let mut budget = serde_saphyr::Budget::default();
            budget.max_depth = 48;
            budget.max_nodes = 200_000;
            budget.max_total_scalar_bytes = 8 << 20;
            options.budget = Some(budget);
            serde_saphyr::from_str_with_options(s, options).map_err(invalid)?
        }
        Data::Toml => {
            let mut doc: toml::Value = toml::from_str(s).map_err(invalid)?;
            normalize(&mut doc)?;
            serde_json::to_value(doc)?
        }
    };
    if sort {
        v.sort_all_objects()
    }
    match to {
        Data::Json => Ok(serde_json::to_string_pretty(&v)?),
        Data::Yaml => serde_saphyr::to_string(&v).map_err(invalid),
        Data::Toml => toml::to_string_pretty(&v).map_err(invalid),
    }
}
#[derive(PartialEq)]
enum Dimension {
    Length,
    Mass,
    Temperature,
    Pressure,
    Energy,
    Power,
    Speed,
    Size,
    Angle,
    Frequency,
}
macro_rules! units{($([$dim:ident]: $($name:ident=$id:literal,$factor:expr,$bias:expr);+;)+)=>{
 choices!(Unit,$($($name=$id),+),+);
 impl Unit{fn params(self)->(Dimension,f64,f64){match self{$($(Self::$name=>(Dimension::$dim,$factor,$bias)),+),+}}}
 #[test]fn unit_roundtrips(){$(let units=[$(Unit::$name),+];for u in units{for v in units{let y=unit(123.456,u,v).unwrap();assert!((unit(y,v,u).unwrap()-123.456).abs()<1e-8)}})+assert!(unit(1.,Unit::Meter,Unit::Watt).is_err());assert_eq!(unit(32.,Unit::Fahrenheit,Unit::Celsius).unwrap(),0.)}
}}
units! {
 [Length]: Meter="m",1.,0.;Km="km",1000.,0.;Cm="cm",0.01,0.;Mm="mm",0.001,0.;Inch="in",0.0254,0.;Foot="ft",0.3048,0.;Mile="mi",1609.344,0.;Yard="yd",0.9144,0.;
 [Mass]: Kg="kg",1.,0.;Gram="g",0.001,0.;Mg="mg",1e-6,0.;Lb="lb",0.45359237,0.;Oz="oz",0.45359237/16.,0.;
 [Temperature]: Celsius="C",1.,0.;Fahrenheit="F",5./9.,-32.;Kelvin="K",1.,-273.15;
 [Pressure]: Pa="Pa",1.,0.;Kpa="kPa",1000.,0.;Bar="bar",1e5,0.;Atm="atm",101325.,0.;Psi="psi",0.45359237*9.80665/0.0254f64.powi(2),0.;
 [Energy]: Joule="J",1.,0.;Kj="kJ",1000.,0.;Cal="cal",4.184,0.;Kwh="kWh",3.6e6,0.;
 [Power]: Watt="W",1.,0.;Kw="kW",1000.,0.;Mw="MW",1e6,0.;Hp="hp",550.*0.3048*0.45359237*9.80665,0.;
 [Speed]: Mps="m/s",1.,0.;Kph="km/h",1./3.6,0.;Mph="mph",0.44704,0.;Knot="kn",1852./3600.,0.;
 [Size]: Bit="bit",0.125,0.;Byte="B",1.,0.;Kb="KB",1e3,0.;Mb="MB",1e6,0.;Gb="GB",1e9,0.;Tb="TB",1e12,0.;Kib="KiB",1024.,0.;Mib="MiB",1048576.,0.;Gib="GiB",1073741824.,0.;Tib="TiB",1099511627776.,0.;
 [Angle]: Rad="rad",1.,0.;Deg="deg",std::f64::consts::PI/180.,0.;Turn="turn",std::f64::consts::TAU,0.;
 [Frequency]: Hz="Hz",1.,0.;Khz="kHz",1e3,0.;Mhz="MHz",1e6,0.;Ghz="GHz",1e9,0.;
}
pub fn unit(value: f64, from: Unit, to: Unit) -> Result<f64> {
    let (a, x, b) = from.params();
    let (c, y, d) = to.params();
    let v = (value + b) * x / y - d;
    if a != c || !v.is_finite() {
        return Err(invalid("incompatible units or nonfinite result"));
    }
    Ok(v)
}
#[test]
fn structured_roundtrips() {
    for t in [Data::Json, Data::Toml, Data::Yaml] {
        let out = data(&br#"{"z":4,"a":[1,2]}"#[..], Data::Json, t, true).unwrap();
        let s = data(out.as_bytes(), t, Data::Json, true).unwrap();
        assert!(s.find('a') < s.find('z'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&s).unwrap(),
            serde_json::json!({"a":[1,2],"z":4})
        );
        assert!(data(&b"["[..], t, Data::Json, false).is_err())
    }
}
