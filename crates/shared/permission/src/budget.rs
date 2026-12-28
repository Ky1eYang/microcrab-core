//! Compact JSON byte counter matching `serde_json::to_vec` (allocates only for finite floats).
use alloc::format;
use alloc::string::{String, ToString};
use core::fmt::{self, Write as _};
use serde::{Serialize, ser};

#[derive(Debug)]
struct BudgetError(String);

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for BudgetError {}

impl ser::Error for BudgetError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

const EXCEEDED: &str = "encoded byte budget exceeded";

struct Counter {
    remaining: usize,
}

impl Counter {
    fn add(&mut self, bytes: usize) -> Result<(), BudgetError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or_else(|| BudgetError(EXCEEDED.into()))?;
        Ok(())
    }

    fn add_display(&mut self, value: impl fmt::Display) -> Result<(), BudgetError> {
        struct CountWriter<'a>(&'a mut Counter);
        impl fmt::Write for CountWriter<'_> {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.0.add(s.len()).map_err(|_| fmt::Error)
            }
        }
        write!(CountWriter(self), "{value}").map_err(|_| BudgetError(EXCEEDED.into()))
    }

    fn add_json_str(&mut self, text: &str) -> Result<(), BudgetError> {
        let mut total = 2usize; // opening and closing quotes
        for b in text.bytes() {
            let step = match b {
                b'"' | b'\\' | 8 | b'\t' | b'\n' | 12 | b'\r' => 2,
                0..=31 => 6,
                _ => 1,
            };
            total = total
                .checked_add(step)
                .ok_or_else(|| BudgetError(EXCEEDED.into()))?;
            if total > self.remaining {
                return Err(BudgetError(EXCEEDED.into()));
            }
        }
        self.add(total)
    }

    fn add_u8_decimal(&mut self, value: u8) -> Result<(), BudgetError> {
        let digits = if value >= 100 {
            3
        } else if value >= 10 {
            2
        } else {
            1
        };
        self.add(digits)
    }
}

struct SeqCounter<'a> {
    counter: &'a mut Counter,
    first: bool,
}

impl ser::SerializeSeq for SeqCounter<'_> {
    type Ok = ();
    type Error = BudgetError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), BudgetError> {
        if !self.first {
            self.counter.add(1)?;
        }
        self.first = false;
        value.serialize(&mut *self.counter)
    }

    fn end(self) -> Result<(), BudgetError> {
        self.counter.add(1)
    }
}

impl ser::SerializeTuple for SeqCounter<'_> {
    type Ok = ();
    type Error = BudgetError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), BudgetError> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<(), BudgetError> {
        ser::SerializeSeq::end(self)
    }
}

impl ser::SerializeTupleStruct for SeqCounter<'_> {
    type Ok = ();
    type Error = BudgetError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), BudgetError> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<(), BudgetError> {
        ser::SerializeSeq::end(self)
    }
}

struct VariantSeqCounter<'a> {
    counter: &'a mut Counter,
    first: bool,
}

impl ser::SerializeTupleVariant for VariantSeqCounter<'_> {
    type Ok = ();
    type Error = BudgetError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), BudgetError> {
        if !self.first {
            self.counter.add(1)?;
        }
        self.first = false;
        value.serialize(&mut *self.counter)
    }

    fn end(self) -> Result<(), BudgetError> {
        self.counter.add(2) // `]}`
    }
}

struct MapCounter<'a> {
    counter: &'a mut Counter,
    first: bool,
}

struct KeySerializer<'a>(&'a mut Counter);

impl<'a> ser::Serializer for KeySerializer<'a> {
    type Ok = ();
    type Error = BudgetError;
    type SerializeSeq = ser::Impossible<(), BudgetError>;
    type SerializeTuple = ser::Impossible<(), BudgetError>;
    type SerializeTupleStruct = ser::Impossible<(), BudgetError>;
    type SerializeTupleVariant = ser::Impossible<(), BudgetError>;
    type SerializeMap = ser::Impossible<(), BudgetError>;
    type SerializeStruct = ser::Impossible<(), BudgetError>;
    type SerializeStructVariant = ser::Impossible<(), BudgetError>;

    fn serialize_bool(self, _: bool) -> Result<(), BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_i8(self, v: i8) -> Result<(), BudgetError> {
        self.0.add(1)?;
        self.0.add_display(v)?;
        self.0.add(1)
    }
    fn serialize_i16(self, v: i16) -> Result<(), BudgetError> {
        self.0.add(1)?;
        self.0.add_display(v)?;
        self.0.add(1)
    }
    fn serialize_i32(self, v: i32) -> Result<(), BudgetError> {
        self.0.add(1)?;
        self.0.add_display(v)?;
        self.0.add(1)
    }
    fn serialize_i64(self, v: i64) -> Result<(), BudgetError> {
        self.0.add(1)?;
        self.0.add_display(v)?;
        self.0.add(1)
    }
    fn serialize_i128(self, v: i128) -> Result<(), BudgetError> {
        self.0.add(1)?;
        self.0.add_display(v)?;
        self.0.add(1)
    }
    fn serialize_u8(self, v: u8) -> Result<(), BudgetError> {
        self.0.add(1)?;
        self.0.add_u8_decimal(v)?;
        self.0.add(1)
    }
    fn serialize_u16(self, v: u16) -> Result<(), BudgetError> {
        self.0.add(1)?;
        self.0.add_display(v)?;
        self.0.add(1)
    }
    fn serialize_u32(self, v: u32) -> Result<(), BudgetError> {
        self.0.add(1)?;
        self.0.add_display(v)?;
        self.0.add(1)
    }
    fn serialize_u64(self, v: u64) -> Result<(), BudgetError> {
        self.0.add(1)?;
        self.0.add_display(v)?;
        self.0.add(1)
    }
    fn serialize_u128(self, v: u128) -> Result<(), BudgetError> {
        self.0.add(1)?;
        self.0.add_display(v)?;
        self.0.add(1)
    }
    fn serialize_f32(self, _: f32) -> Result<(), BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_f64(self, _: f64) -> Result<(), BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_char(self, v: char) -> Result<(), BudgetError> {
        let mut buf = [0u8; 4];
        self.0.add_json_str(v.encode_utf8(&mut buf))
    }
    fn serialize_str(self, v: &str) -> Result<(), BudgetError> {
        self.0.add_json_str(v)
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_none(self) -> Result<(), BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<(), BudgetError> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<(), BudgetError> {
        self.0.add_json_str(variant)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), BudgetError> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, BudgetError> {
        Err(BudgetError("key must be a string".into()))
    }
}

impl ser::SerializeMap for MapCounter<'_> {
    type Ok = ();
    type Error = BudgetError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), BudgetError> {
        if !self.first {
            self.counter.add(1)?;
        }
        self.first = false;
        key.serialize(KeySerializer(&mut *self.counter))
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), BudgetError> {
        self.counter.add(1)?; // `:`
        value.serialize(&mut *self.counter)
    }

    fn end(self) -> Result<(), BudgetError> {
        self.counter.add(1)
    }
}

impl ser::SerializeStruct for MapCounter<'_> {
    type Ok = ();
    type Error = BudgetError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), BudgetError> {
        if !self.first {
            self.counter.add(1)?;
        }
        self.first = false;
        self.counter.add_json_str(key)?;
        self.counter.add(1)?; // `:`
        value.serialize(&mut *self.counter)
    }

    fn end(self) -> Result<(), BudgetError> {
        self.counter.add(1)
    }
}

struct VariantStructCounter<'a> {
    counter: &'a mut Counter,
    first: bool,
}

impl ser::SerializeStructVariant for VariantStructCounter<'_> {
    type Ok = ();
    type Error = BudgetError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), BudgetError> {
        if !self.first {
            self.counter.add(1)?;
        }
        self.first = false;
        self.counter.add_json_str(key)?;
        self.counter.add(1)?; // `:`
        value.serialize(&mut *self.counter)
    }

    fn end(self) -> Result<(), BudgetError> {
        self.counter.add(2) // `}}`
    }
}

impl<'a> ser::Serializer for &'a mut Counter {
    type Ok = ();
    type Error = BudgetError;
    type SerializeSeq = SeqCounter<'a>;
    type SerializeTuple = SeqCounter<'a>;
    type SerializeTupleStruct = SeqCounter<'a>;
    type SerializeTupleVariant = VariantSeqCounter<'a>;
    type SerializeMap = MapCounter<'a>;
    type SerializeStruct = MapCounter<'a>;
    type SerializeStructVariant = VariantStructCounter<'a>;

    fn serialize_bool(self, v: bool) -> Result<(), BudgetError> {
        self.add(if v { 4 } else { 5 })
    }
    fn serialize_i8(self, v: i8) -> Result<(), BudgetError> {
        self.add_display(v)
    }
    fn serialize_i16(self, v: i16) -> Result<(), BudgetError> {
        self.add_display(v)
    }
    fn serialize_i32(self, v: i32) -> Result<(), BudgetError> {
        self.add_display(v)
    }
    fn serialize_i64(self, v: i64) -> Result<(), BudgetError> {
        self.add_display(v)
    }
    fn serialize_i128(self, v: i128) -> Result<(), BudgetError> {
        self.add_display(v)
    }
    fn serialize_u8(self, v: u8) -> Result<(), BudgetError> {
        self.add_u8_decimal(v)
    }
    fn serialize_u16(self, v: u16) -> Result<(), BudgetError> {
        self.add_display(v)
    }
    fn serialize_u32(self, v: u32) -> Result<(), BudgetError> {
        self.add_display(v)
    }
    fn serialize_u64(self, v: u64) -> Result<(), BudgetError> {
        self.add_display(v)
    }
    fn serialize_u128(self, v: u128) -> Result<(), BudgetError> {
        self.add_display(v)
    }
    fn serialize_f32(self, v: f32) -> Result<(), BudgetError> {
        if !v.is_finite() {
            return self.add(4);
        }
        let encoded = serde_json::to_string(&v).map_err(|e| BudgetError(e.to_string()))?;
        self.add(encoded.len())
    }
    fn serialize_f64(self, v: f64) -> Result<(), BudgetError> {
        if !v.is_finite() {
            return self.add(4);
        }
        let encoded = serde_json::to_string(&v).map_err(|e| BudgetError(e.to_string()))?;
        self.add(encoded.len())
    }
    fn serialize_char(self, v: char) -> Result<(), BudgetError> {
        let mut buf = [0u8; 4];
        self.add_json_str(v.encode_utf8(&mut buf))
    }
    fn serialize_str(self, v: &str) -> Result<(), BudgetError> {
        self.add_json_str(v)
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<(), BudgetError> {
        self.add(1)?; // `[`
        for (i, &b) in v.iter().enumerate() {
            if i > 0 {
                self.add(1)?;
            }
            self.add_u8_decimal(b)?;
        }
        self.add(1) // `]`
    }
    fn serialize_none(self) -> Result<(), BudgetError> {
        self.add(4)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), BudgetError> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), BudgetError> {
        self.add(4)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), BudgetError> {
        self.add(4)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<(), BudgetError> {
        self.add_json_str(variant)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), BudgetError> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), BudgetError> {
        self.add(1)?; // `{`
        self.add_json_str(variant)?;
        self.add(1)?; // `:`
        value.serialize(&mut *self)?;
        self.add(1) // `}`
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, BudgetError> {
        self.add(1)?; // `[`
        Ok(SeqCounter {
            counter: self,
            first: true,
        })
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, BudgetError> {
        self.serialize_seq(None)
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, BudgetError> {
        self.serialize_seq(None)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, BudgetError> {
        self.add(1)?; // `{`
        self.add_json_str(variant)?;
        self.add(2)?; // `:[`
        Ok(VariantSeqCounter {
            counter: self,
            first: true,
        })
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, BudgetError> {
        self.add(1)?; // `{`
        Ok(MapCounter {
            counter: self,
            first: true,
        })
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, BudgetError> {
        self.add(1)?; // `{`
        Ok(MapCounter {
            counter: self,
            first: true,
        })
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, BudgetError> {
        self.add(1)?; // `{`
        self.add_json_str(variant)?;
        self.add(2)?; // `:{`
        Ok(VariantStructCounter {
            counter: self,
            first: true,
        })
    }
}

pub(crate) fn check(
    value: &impl Serialize,
    limit: usize,
    label: &str,
) -> Result<(), crate::ValidationError> {
    let mut counter = Counter { remaining: limit };
    value
        .serialize(&mut counter)
        .map_err(|e| crate::ValidationError(format!("{label}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, ArgumentPredicate, CompiledBranch, CompiledToolPolicy, Matcher, Permission, PermissionConfig};
    use serde_json::json;

    fn exact_count(value: &impl Serialize) -> usize {
        let exact = serde_json::to_vec(value).unwrap().len();
        assert!(check(value, exact, "exact").is_ok());
        if exact > 0 {
            assert!(check(value, exact - 1, "under").is_err());
        }
        exact
    }

    #[test]
    fn json_byte_counter_matches_serde_json_to_vec_exactly() {
        let config = PermissionConfig {
            agent: "coding-λ".into(),
            mode: "edit\"\\test\n\t\r\x08\x0c\x1f".into(),
            provider_defaults: vec![Permission {
                agent: None,
                mode: Some("plan".into()),
                tool: Some(Matcher::Glob("fs_*".into())),
                args: vec![ArgumentPredicate {
                    pointer: "/path".into(),
                    matcher: Matcher::Regex("^(a|b)\\.rs$".into()),
                }],
                action: Action::Ask,
            }],
            defaults: vec![],
            overrides: vec![],
            review: false,
        };
        assert_eq!(exact_count(&config), serde_json::to_vec(&config).unwrap().len());

        let compiled = CompiledToolPolicy::AllOf {
            policies: vec![
                CompiledToolPolicy::Static {
                    action: Action::Allow,
                },
                CompiledToolPolicy::Conditional {
                    branches: vec![CompiledBranch {
                        args: vec![],
                        action: Action::Deny,
                        source: Some("override:0".into()),
                    }],
                    default_action: Action::Ask,
                },
            ],
        };
        assert_eq!(
            exact_count(&compiled),
            serde_json::to_vec(&compiled).unwrap().len()
        );

        let mixed = json!({
            "null": null,
            "t": true,
            "f": false,
            "ints": [-128, 0, 42, 18446744073709551615u64],
            "floats": [0.0, 1.5, -3.25e12],
            "str": "hello \"world\" \\\n\x00\x1bλ🦀",
            "bytes": [0u8, 9u8, 10u8, 99u8, 255u8],
            "nested": [{"a": []}]
        });
        assert_eq!(exact_count(&mixed), serde_json::to_vec(&mixed).unwrap().len());

        #[derive(Serialize)]
        enum Variant {
            Unit,
            Newtype(i32),
            Tuple(u8, &'static str),
            Struct { x: bool, y: &'static str },
        }
        for v in [
            Variant::Unit,
            Variant::Newtype(-7),
            Variant::Tuple(12, "hi\n"),
            Variant::Struct { x: true, y: "z\"" },
        ] {
            assert_eq!(exact_count(&v), serde_json::to_vec(&v).unwrap().len());
        }

        // Edge cases: i128/u128 (supported in serde_json 1.0.154), non-finite/-0.0 floats, integer map keys, collect_str.
        for n in [i128::MIN, -1i128, 1i128, i128::MAX] {
            assert_eq!(exact_count(&n), serde_json::to_vec(&n).unwrap().len());
        }
        for n in [0u128, 1u128, u128::MAX] {
            assert_eq!(exact_count(&n), serde_json::to_vec(&n).unwrap().len());
        }

        for f in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.0_f64] {
            assert_eq!(exact_count(&f), serde_json::to_vec(&f).unwrap().len());
        }

        let mut int_map = alloc::collections::BTreeMap::new();
        int_map.insert(-7i32, "v");
        int_map.insert(42i32, "w");
        assert_eq!(exact_count(&int_map), serde_json::to_vec(&int_map).unwrap().len());

        struct DisplayVal;
        impl Serialize for DisplayVal {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(&format_args!("k=\"{}\"", 99))
            }
        }
        assert_eq!(
            exact_count(&DisplayVal),
            serde_json::to_vec(&DisplayVal).unwrap().len()
        );
    }
}
