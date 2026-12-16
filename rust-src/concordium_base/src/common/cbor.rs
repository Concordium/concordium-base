//! # CBOR serialization
//! This module implementations generic CBOR serialization based on data models
//! defined via Rust types. Types should implement [`CborSerialize`] and
//! [`CborDeserialize`] to define the serialization structure. The interface to
//! implement the serialization goes through [`CborEncoder`] and [`CborDecoder`]
//! that implements the CBOR encoding format. The module implements
//! serialization of primitive Rust types like integers, strings and byte
//! arrays.
//!
//! ## Deriving `CborSerialize` and `CborDeserialize`
//!
//! ### Structs
//!
//! [`CborSerialize`] and [`CborDeserialize`] can be derived on structs with
//! named fields and struct tuples:
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! struct TestStruct {
//!     field1: u64,
//!     field2: String,
//! }
//!
//! #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
//! struct TestTuple(u64, String);
//! ```
//!
//! Structs with named fields are serialized as CBOR maps using camel cased
//! field names as keys (of data item type text) and tuples are serialized as
//! CBOR arrays.
//!
//! ### Enums
//!
//! [`CborSerialize`] and [`CborDeserialize`] can be derived on enums using
//! `map` or `tagged` representation.
//!
//! Using `#[cbor(map)]` represents the enum as a map with a single key
//! that is the variant name camel cased (the key is a text data item).
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! #[cbor(map)]
//! enum TestEnum {
//!     Var1(u64),
//!     Var2(String),
//! }
//! ```
//!
//! Using `#[cbor(tagged)]` represents the enum as a tagged data item.
//! At most one of the variants can be untagged:
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! #[cbor(tagged)]
//! enum TestEnum {
//!     #[cbor(tag = 39991)]
//!     Var1(u64),
//!     #[cbor(tag = 39992)]
//!     Var2(bool),
//!     Var3(String),
//! }
//! ```
//!
//! Each variant is serialized prefixed with the declared tag (except for the
//! untagged variant).
//!
//! All enum variants must be single element tuples.
//!
//! ### `CborMaybeKnown` type
//!
//! In the enum examples above, the type `CborMaybeKnown<TestEnum>` will implement
//! `CborSerialize` and `CborDeserialize`. Wrapping enums in the `CborMaybeKnown` types will deserialize known variants to
//! `CborMaybeKnown::Known` and unknown variants to `CborMaybeKnown::Unknown`. In the case of deserializing an unknown variant in the map representation,
//! the value in `CborMaybeKnown::Unknown` will be a [`Value::Map`](value::Value::Map) with a single entry. In the case of the tagged representation, the value
//! in `CborMaybeKnown::Unknown` will be a [`Value::Tag`](value::Value::Tag) including the tagged value.
//! In any case, deserializing to `CborMaybeKnown<TestEnum>` and serializing again, will be the identity operation, no
//! matter if the variant is known or not.
//!
//! ### Supported attributes
//!
//! #### `cbor(key)`
//! For structs with named fields, set map key explicit to positive (integer)
//! data item:
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! struct TestStruct {
//!     #[cbor(key = 1)]
//!     field1: u64,
//! }
//! ```
//!
//! In this example, the field is encoded with a key that is the positive
//! (integer) data item `1`, instead of using the field name.
//!
//! #### `cbor(tag)`
//! Adds tag <https://www.rfc-editor.org/rfc/rfc8949.html#name-tagging-of-items> to encoded
//! data item:
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! #[cbor(tag = 39999)]
//! struct TestStruct {
//!     field1: u64,
//! }
//! ```
//!
//! In this example the tag 39999 is prefixed the encoding of `TestStruct` in
//! the CBOR.
//!
//! The attribute is also needed on enum variants when using `tagged`
//! representations, see example above.
//!
//! #### `cbor(peek_tag)`
//! For enums using `tagged` representation, marks the enum variant
//! as being prefixed with this tag, without serializing/deserializing the tag:
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! enum TestEnum {
//!     #[cbor(tag = 39991)]
//!     Var1(u64),
//!     #[cbor(peek_tag = 39992)]
//!     Var2(TaggedStruct),
//! }
//!
//! #[derive(CborSerialize, CborDeserialize)]
//! #[cbor(tag = 39992)]
//! struct TaggedStruct(String);
//! ```
//!
//! In this example, the tag `39992` is serialized as part of `TaggedStruct`,
//! not as part of serializing the enum `TestEnum`.
//!
//! #### `cbor(transparent)`
//! Serializes the type as the (single) field in the struct.
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! struct TestStruct {
//!     field1: u64,
//! }
//!
//! #[derive(CborSerialize, CborDeserialize)]
//! #[cbor(transparent)]
//! struct TestStructWrapper(TestStruct);
//! ```
//!
//! In this example `TestStructWrapper` is serialized as `TestStruct`.
//!
//! #### `cbor(tuple)`
//! Serializes the struct as a tuple of its fields, instead of a map with field
//! names as keys.
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! #[cbor(tuple)]
//! struct TestStruct {
//!    field1: u64,
//!    field2: String,
//! }
//! ```
//!
//! In this example, `TestStruct { field1: 3, field2: "abcd".to_string() }` is
//! serialized as the CBOR array `[3, "abcd"]` instead of the CBOR map
//! `{"field1": 3, "field2": "abcd"}`.
//!
//! #### `cbor(default)`
//! When applied to a field in a struct with named fields, if the field is not
//! present in the CBOR map, the field is deserialized to the specified default
//! value. The field is omitted from the serialization if the value is equal
//! to the specified default.
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! struct TestStruct {
//!    #[cbor(default = 0)]
//!    field1: u64,
//!    #[cbor(default = false)]
//!    field2: bool,
//! }
//! ```
//!
//! Note: this differs from the [CDDL specification](https://datatracker.ietf.org/doc/html/rfc8610#section-3.8.6)
//! of the `.default` control operator in that this implementation permits the
//! field to appear with the default value in the CBOR map, while the CDDL
//! specification requires the field to be omitted from the CBOR map.
//!
//! #### `cbor(other)`
//! This attribute can be applied to a variant in an enum for a field in a
//! struct. When applied to a variant in an enum represented as a CBOR map,
//! "unknown" map entries are deserialized to this variant.
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! #[cbor(map)]
//! enum TestEnum {
//!     Var1(u64),
//!     Var2(String),
//!     #[cbor(other)]
//!     Unknown(String, value::Value),
//! }
//! ```
//!
//! In this example, entries in the CBOR map that is not present in the enum are
//! deserialized as `Unknown`. The `#[cbor(other)]` variant is a tuple of
//! the map key and the map value.
//!
//! When applied to a variant in an enum represented with tags,
//! tags not declared in the enum are deserialized to this variant.
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! #[cbor(tagged)]
//! enum TestEnum {
//!     #[cbor(tag = 39991)]
//!     Var1(u64),
//!     #[cbor(tag = 39991)]
//!     Var2(String),
//!     #[cbor(other)]
//!     Unknown(u64, value::Value),
//! }
//! ```
//!
//! In this example, entries in the CBOR map that is not present in the enum are
//! deserialized as `Unknown`. The `#[cbor(other)]` variant is a tuple of
//! the tag and tagged data item.
//!
//! When applied to a field in a struct with named fields, "unknown" map entries
//! are deserialized into this field.
//!
//! ```ignore
//! #[derive(CborSerialize, CborDeserialize)]
//! struct TestStruct {
//!     field1:  u64,
//!     #[cbor(other)]
//!     unknown: HashMap<MapKey, value::Value>,
//! }
//! ```
//!
//! In this example, entries in the CBOR map that are not present in the struct
//! are each deserialized into an entry in the map in the field `unknown`.

mod composites;
/// CBOR serialization of types from `concordium-contracts-common`
mod contracts_common_types;
mod decoder;
mod encoder;
mod primitives;
/// Serde serialization of the types in `cbor` module
pub(crate) mod serde;
/// Dynamic data model for generic CBOR
pub mod value;

pub use composites::*;
use core::mem::size_of;
pub use decoder::*;
pub use encoder::*;
pub use primitives::*;
use std::collections::HashMap;

use anyhow::anyhow;

use ciborium_ll::{simple, Header};
use concordium_base_derive::{CborDeserialize, CborSerialize};
use std::convert::Infallible;
use std::{
    fmt::{Debug, Display},
    hash::Hash,
};

/// Maximum number of bytes to pre-allocate when decoding or deserializing CBOR vectors and maps.
/// This cap helps prevent excessive memory usage for large or untrusted inputs.
const MAX_PRE_ALLOCATED_SIZE: usize = 4096;

/// Cap the allocated length to a fixed byte size (4kb currently)
fn cap_capacity<T>(length: usize) -> usize {
    length.min(
        MAX_PRE_ALLOCATED_SIZE
            .checked_div(size_of::<T>())
            .unwrap_or(MAX_PRE_ALLOCATED_SIZE),
    )
}

/// Reexports and types for derive macros
#[doc(hidden)]
pub mod __private {
    // Reexports
    pub use anyhow;

    // Types used by macros
    use super::*;
    /// Like `CborMaybeKnown` but allows specifying residual type
    pub enum MaybeKnown<A, R> {
        Known(A),
        Unknown(R),
    }

    impl<A, R> MaybeKnown<A, R> {
        pub fn known_or_else<E, F>(self, error: F) -> Result<A, E>
        where
            F: FnOnce(R) -> E,
        {
            match self {
                Self::Unknown(residual) => Err(error(residual)),
                Self::Known(output) => Ok(output),
            }
        }

        pub fn map_unknown<F>(self, f: F) -> CborMaybeKnown<A>
        where
            F: FnOnce(R) -> value::Value,
        {
            match self {
                Self::Known(x) => CborMaybeKnown::Known(x),
                Self::Unknown(r) => CborMaybeKnown::Unknown(f(r)),
            }
        }
    }
}

/// How to handle unknown keys in decoded CBOR maps.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum UnknownMapKeys {
    /// Ignore unknown keys and their value
    #[default]
    Ignore,
    /// Fail if unknown keys are encountered
    Fail,
}

/// How to handle indefinite-length strings, byte strings, arrays, and maps when decoding.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum IndefiniteLengths {
    /// Accept indefinite-length items.
    #[default]
    Allow,
    /// Reject indefinite-length items.
    Reject,
}

/// How to handle positive and negative bignum tags (2 and 3) when decoding.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum BignumTags {
    /// Allow bignum tags.
    #[default]
    Allow,
    /// Reject bignum tags.
    Reject,
}

/// Options applied when serializing and deserializing.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct SerializationOptions {
    unknown_map_keys: UnknownMapKeys,
    indefinite_lengths: IndefiniteLengths,
    bignum_tags: BignumTags,
    max_nesting_depth: usize,
}

impl Default for SerializationOptions {
    fn default() -> Self {
        Self {
            unknown_map_keys: UnknownMapKeys::default(),
            indefinite_lengths: IndefiniteLengths::default(),
            bignum_tags: BignumTags::default(),
            max_nesting_depth: 128,
        }
    }
}

impl SerializationOptions {
    /// Sets how unknown keys in decoded CBOR maps are handled.
    pub fn unknown_map_keys(self, unknown_map_keys: UnknownMapKeys) -> Self {
        Self {
            unknown_map_keys,
            ..self
        }
    }

    /// Returns the policy for unknown keys in decoded CBOR maps.
    pub fn unknown_map_keys_policy(&self) -> UnknownMapKeys {
        self.unknown_map_keys
    }

    /// Sets how indefinite-length items are handled when decoding.
    pub fn indefinite_lengths(self, indefinite_lengths: IndefiniteLengths) -> Self {
        Self {
            indefinite_lengths,
            ..self
        }
    }

    /// Sets how bignum tags are handled when decoding.
    pub fn bignum_tags(self, bignum_tags: BignumTags) -> Self {
        Self {
            bignum_tags,
            ..self
        }
    }

    /// Sets the finite maximum depth of nested CBOR arrays, maps, and tags.
    pub fn max_nesting_depth(self, max_nesting_depth: usize) -> Self {
        Self {
            max_nesting_depth,
            ..self
        }
    }
}

/// Error for serializing or deserializing CBOR
#[derive(thiserror::Error, Debug)]
#[error(transparent)]
pub struct CborSerializationError(#[from] anyhow::Error);

impl CborSerializationError {
    pub fn expected_tag(expected: u64, actual: u64) -> Self {
        anyhow!("expected tag {}, was {}", expected, actual).into()
    }

    pub fn expected_data_item(expected: DataItemType, actual: DataItemType) -> Self {
        anyhow!("expected data item {:?}, was {:?}", expected, actual).into()
    }

    pub fn remaining_data(offset: usize) -> Self {
        anyhow!("data remaining after parse at offset {}", offset).into()
    }

    pub fn expected_map_key(expected: u64, actual: u64) -> Self {
        anyhow!("expected map key {}, was {}", expected, actual).into()
    }

    pub fn unknown_map_key(key: MapKeyRef) -> Self {
        anyhow!("unknown map key {:?}", key).into()
    }

    pub fn invalid_data(message: impl Display) -> Self {
        anyhow!("invalid data: {}", message).into()
    }

    pub fn map_value_missing(key: MapKeyRef) -> Self {
        anyhow!("map value for key {:?} not present and cannot be null", key).into()
    }

    pub fn array_size(expected: usize, actual: Option<usize>) -> Self {
        if let Some(actual) = actual {
            anyhow!("expected array length {}, was {}", expected, actual).into()
        } else {
            anyhow!("expected array length {}, was indefinite", expected).into()
        }
    }

    pub fn map_size(expected: usize, actual: Option<usize>) -> Self {
        if let Some(actual) = actual {
            anyhow!("expected map size {}, was {}", expected, actual).into()
        } else {
            anyhow!("expected map size {}, was indefinite", expected).into()
        }
    }

    /// Returns an error indicating that CBOR nesting exceeded `max_nesting_depth`.
    pub fn nesting_limit_exceeded(max_nesting_depth: usize) -> Self {
        anyhow!("maximum nesting depth of {} exceeded", max_nesting_depth).into()
    }
}

/// Result of serialization or deserialization
pub type CborSerializationResult<T> = Result<T, CborSerializationError>;

impl<E> From<ciborium_ll::Error<E>> for CborSerializationError
where
    E: std::error::Error,
{
    fn from(err: ciborium_ll::Error<E>) -> Self {
        match err {
            ciborium_ll::Error::Io(err) => anyhow!("IO error: {}", err).into(),
            ciborium_ll::Error::Syntax(offset) => anyhow!("CBOR syntax error at {}", offset).into(),
        }
    }
}

impl From<std::io::Error> for CborSerializationError {
    fn from(err: std::io::Error) -> Self {
        anyhow!("IO error: {}", err).into()
    }
}

#[test]
fn decode_can_reject_indefinite_lengths() {
    let options = SerializationOptions::default().indefinite_lengths(IndefiniteLengths::Reject);
    for input in ["5fff", "7fff", "9fff", "bfff", "819fff"] {
        let bytes = hex::decode(input).unwrap();
        assert!(cbor_decode::<value::Value>(&bytes).is_ok(), "{input}");
        assert!(
            cbor_decode_with_options::<value::Value>(&bytes, options).is_err(),
            "{input}"
        );
    }
    assert!(cbor_decode_with_options::<value::Value>([0xc2, 0x41, 1], options).is_ok());
}

#[test]
fn decode_can_reject_bignum_tags() {
    let options = SerializationOptions::default().bignum_tags(BignumTags::Reject);
    for bytes in [[0xc2, 0x41, 1], [0xc3, 0x41, 1]] {
        assert!(cbor_decode::<value::Value>(bytes).is_ok());
        assert!(cbor_decode_with_options::<value::Value>(bytes, options).is_err());
    }
    assert!(cbor_decode_with_options::<value::Value>([0x9f, 0xff], options).is_ok());
}

#[test]
fn strict_decode_preserves_opaque_cbor() {
    let options = SerializationOptions::default()
        .indefinite_lengths(IndefiniteLengths::Reject)
        .bignum_tags(BignumTags::Reject);
    let opaque = hex::decode("449fffc240").unwrap();
    let decoded =
        cbor_decode_with_options::<crate::protocol_level_tokens::RawCbor>(&opaque, options)
            .unwrap();
    assert_eq!(decoded.as_ref(), &opaque[1..]);
}

/// Encodes the given value as CBOR
pub fn cbor_encode<T: CborSerialize + ?Sized>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut encoder = Encoder::new(VecWrite(&mut bytes));
    into_ok(value.serialize(&mut encoder));
    bytes
}

/// Assert error is not possible. Replace with `Result::into_ok` when stabilized
fn into_ok<T>(res: Result<T, Infallible>) -> T {
    match res {
        Ok(x) => x,
        Err(e) => match e {},
    }
}

/// Decodes value from the given CBOR. If all input is not parsed,
/// an error is returned.
pub fn cbor_decode<T: CborDeserialize>(cbor: impl AsRef<[u8]>) -> CborSerializationResult<T> {
    cbor_decode_with_options(cbor, SerializationOptions::default())
}

/// Decodes value from the given CBOR. If all input is not parsed,
/// an error is returned.
pub fn cbor_decode_with_options<T: CborDeserialize>(
    cbor: impl AsRef<[u8]>,
    options: SerializationOptions,
) -> CborSerializationResult<T> {
    let cbor = cbor.as_ref();
    let mut decoder = Decoder::new(cbor, options);
    let value = T::deserialize(&mut decoder)?;
    if decoder.offset() != cbor.len() {
        return Err(CborSerializationError::remaining_data(decoder.offset()));
    }
    Ok(value)
}

/// Type that can be CBOR serialized
pub trait CborSerialize {
    /// Serialize value to CBOR
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError>;

    /// Whether the value corresponds to `null`
    fn is_null(&self) -> bool {
        false
    }
}

impl<T: CborSerialize> CborSerialize for Option<T> {
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError> {
        match self {
            None => encoder.encode_simple(simple::NULL),
            Some(value) => value.serialize(encoder),
        }
    }

    fn is_null(&self) -> bool {
        self.is_none()
    }
}

/// Represents a value deserialized from CBOR to a type that may not
/// be able to represent all variants of data.
#[derive(Debug, Clone, PartialEq)]
pub enum CborMaybeKnown<A> {
    /// Known variant.
    Known(A),
    /// Unknown variant, represented by the dynamic type [`value::Value`].
    Unknown(value::Value),
}

/// Type that can be deserialized from CBOR
pub trait CborDeserialize {
    /// Deserialize value from the given decoder
    fn deserialize<C: CborDecoder>(decoder: C) -> CborSerializationResult<Self>
    where
        Self: Sized;

    fn deserialize_maybe_known<C: CborDecoder>(
        decoder: C,
    ) -> CborSerializationResult<CborMaybeKnown<Self>>
    where
        Self: Sized,
    {
        Self::deserialize(decoder).map(CborMaybeKnown::Known)
    }

    /// Produce value corresponding to `null` if possible for this type
    fn null() -> Option<Self>
    where
        Self: Sized,
    {
        None
    }
}

impl<T: CborDeserialize> CborDeserialize for Option<T> {
    fn deserialize<C: CborDecoder>(mut decoder: C) -> CborSerializationResult<Self>
    where
        Self: Sized,
    {
        Ok(match decoder.peek_data_item_header()? {
            DataItemHeader::Simple(simple::NULL) => {
                let value = decoder.decode_simple()?;
                debug_assert_eq!(value, simple::NULL);
                None
            }
            _ => Some(T::deserialize(decoder)?),
        })
    }

    fn null() -> Option<Self>
    where
        Self: Sized,
    {
        Some(None)
    }
}

impl<T: CborSerialize> CborSerialize for CborMaybeKnown<T> {
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError> {
        match self {
            CborMaybeKnown::Unknown(value) => value.serialize(encoder),
            CborMaybeKnown::Known(value) => value.serialize(encoder),
        }
    }
}

impl<T: CborDeserialize> CborDeserialize for CborMaybeKnown<T> {
    fn deserialize<C: CborDecoder>(decoder: C) -> CborSerializationResult<Self>
    where
        Self: Sized,
    {
        T::deserialize_maybe_known(decoder)
    }
}

/// Encoder of CBOR. See <https://www.rfc-editor.org/rfc/rfc8949.html#section-3>
pub trait CborEncoder {
    /// Associated map encoder
    type MapEncoder: CborMapEncoder<WriteError = Self::WriteError>;
    /// Associated array encoder
    type ArrayEncoder: CborArrayEncoder<WriteError = Self::WriteError>;
    /// Error type for the underlying writer
    type WriteError;

    /// Encodes tag data item with given value
    fn encode_tag(&mut self, tag: u64) -> Result<(), Self::WriteError>;

    /// Encodes positive integer data item with given value
    fn encode_positive(self, positive: u64) -> Result<(), Self::WriteError>;

    /// Encodes negative integer data item with given value. Notice that the
    /// value of the data item is -(`negative` + 1)
    fn encode_negative(self, negative: u64) -> Result<(), Self::WriteError>;

    /// Starts encoding of a map of entries (key-value pairs). Returns a
    /// map encoder that must be used to encode the map.
    fn encode_map(self) -> Result<Self::MapEncoder, Self::WriteError>;

    /// Starts encoding of an array of elements. Returns an array encoder
    /// that must be used to encode the array.
    fn encode_array(self) -> Result<Self::ArrayEncoder, Self::WriteError>;

    /// Encodes bytes data item
    fn encode_bytes(self, bytes: &[u8]) -> Result<(), Self::WriteError>;

    /// Encodes text data item
    fn encode_text(self, text: &str) -> Result<(), Self::WriteError>;

    /// Encodes simple value, see <https://www.rfc-editor.org/rfc/rfc8949.html#name-floating-point-numbers-and->
    fn encode_simple(self, simple: u8) -> Result<(), Self::WriteError>;

    /// Encodes float value, see <https://www.rfc-editor.org/rfc/rfc8949.html#name-floating-point-numbers-and->
    fn encode_float(self, float: f64) -> Result<(), Self::WriteError>;
}

/// Encoder of CBOR map
pub trait CborMapEncoder {
    /// Error type for the underlying writer
    type WriteError;

    /// Serialize an entry consisting of a `key` and `value` and add it to the
    /// map (appended to current list of entries). The number of entries
    /// added to the map must equal the size given to
    /// [`CborEncoder::encode_map`] When all entries have been serialized,
    /// [`Self::end`] must be called.
    fn serialize_entry<K: CborSerialize + ?Sized, V: CborSerialize + ?Sized>(
        &mut self,
        key: &K,
        value: &V,
    ) -> Result<(), Self::WriteError>;

    /// End map serialization.
    fn end(self) -> Result<(), Self::WriteError>;
}

/// Encoder of CBOR array
pub trait CborArrayEncoder {
    /// Error type for the underlying writer
    type WriteError;

    /// Serialize an `element` and add it to the array (appended to the current
    /// elements in the array). The number of elements added to the array
    /// must equal the size given to [`CborEncoder::encode_array`]
    /// When all elements have been serialized, [`Self::end`] must be called.
    fn serialize_element<T: CborSerialize + ?Sized>(
        &mut self,
        element: &T,
    ) -> Result<(), Self::WriteError>;

    /// End array serialization.
    fn end(self) -> Result<(), Self::WriteError>;
}

/// Decoder of CBOR. See <https://www.rfc-editor.org/rfc/rfc8949.html#section-3>
pub trait CborDecoder {
    /// Associated tag decoder
    type TagDecoder: CborTagDecoder;
    /// Associated map decoder
    type MapDecoder: CborMapDecoder;
    /// Associated array decoder
    type ArrayDecoder: CborArrayDecoder;

    /// Decode tag data item.
    fn decode_tag(&mut self) -> CborSerializationResult<u64>;

    /// Decode tag data item. Returns a decoder for the tagged value.
    fn decode_tagged(self) -> CborSerializationResult<Self::TagDecoder>;

    /// Decode a tag, check it equals `expected_tag`, and return a decoder for its value.
    fn decode_tagged_expect(self, expected_tag: u64) -> CborSerializationResult<Self::TagDecoder>
    where
        Self: Sized,
    {
        let decoder = self.decode_tagged()?;
        let tag = decoder.tag();
        if tag != expected_tag {
            return Err(CborSerializationError::expected_tag(expected_tag, tag));
        }
        Ok(decoder)
    }

    /// Decode a tag and check it equals `expected_tag`.
    fn decode_tag_expect(&mut self, expected_tag: u64) -> CborSerializationResult<()> {
        let tag = self.decode_tag()?;
        if tag != expected_tag {
            return Err(CborSerializationError::expected_tag(expected_tag, tag));
        }
        Ok(())
    }

    /// Decode positive integer data item
    fn decode_positive(self) -> CborSerializationResult<u64>;

    /// Decode negative integer data item. Notice that the
    /// value of the data item is -(`negative` + 1) where
    /// `negative` is the returned value.
    fn decode_negative(self) -> CborSerializationResult<u64>;

    /// Decode map. Returns a map decoder that must be used to decode the map.
    fn decode_map(self) -> CborSerializationResult<Self::MapDecoder>;

    /// Decode map and check number of entries equals `expected_size`
    fn decode_map_expect_size(
        self,
        expected_size: usize,
    ) -> CborSerializationResult<Self::MapDecoder>
    where
        Self: Sized,
    {
        let map_decoder = self.decode_map()?;
        if map_decoder.size() != Some(expected_size) {
            return Err(CborSerializationError::map_size(
                expected_size,
                map_decoder.size(),
            ));
        }
        Ok(map_decoder)
    }

    /// Decode array. Returns an array decoder that must be used to decode the
    /// array.
    fn decode_array(self) -> CborSerializationResult<Self::ArrayDecoder>;

    /// Decode array and check number of elements equals `expected_size`
    fn decode_array_expect_size(
        self,
        expected_size: usize,
    ) -> CborSerializationResult<Self::ArrayDecoder>
    where
        Self: Sized,
    {
        let array_decoder = self.decode_array()?;
        if array_decoder.size() != Some(expected_size) {
            return Err(CborSerializationError::array_size(
                expected_size,
                array_decoder.size(),
            ));
        }
        Ok(array_decoder)
    }

    /// Decode bytes.
    fn decode_bytes(self) -> CborSerializationResult<Vec<u8>>;

    /// Decode bytes into given `destination`. The length of the bytes data item
    /// must match the `destination` length, else an error is returned.
    fn decode_bytes_exact(self, destination: &mut [u8]) -> CborSerializationResult<()>;

    /// Decode text and return UTF8 encoding.
    fn decode_text(self) -> CborSerializationResult<Vec<u8>>;

    /// Decode simple value, see <https://www.rfc-editor.org/rfc/rfc8949.html#name-floating-point-numbers-and->
    fn decode_simple(self) -> CborSerializationResult<u8>;

    /// Decode float, see <https://www.rfc-editor.org/rfc/rfc8949.html#name-floating-point-numbers-and->
    fn decode_float(self) -> CborSerializationResult<f64>;

    /// Peeks header of next data item to be decoded.
    fn peek_data_item_header(&mut self) -> CborSerializationResult<DataItemHeader>;

    /// Skips next header and potential content for the data item
    fn skip_data_item(self) -> CborSerializationResult<()>;

    /// Serialization options in current context
    fn options(&self) -> SerializationOptions;
}

/// Decoder of a CBOR tagged value.
pub trait CborTagDecoder {
    /// Decoder type used for the tagged value.
    type Decoder<'a>: CborDecoder
    where
        Self: 'a;

    /// The decoded tag.
    fn tag(&self) -> u64;

    /// Borrow the tagged value decoder. In general, this should not be used manually:
    /// use [`Self::deserialize`] instead.
    // NOTE: This is needed by derived tagged types that decode their own untagged representation.
    fn decoder(&mut self) -> Self::Decoder<'_>;

    /// Deserialize the tagged value.
    fn deserialize<T: CborDeserialize>(self) -> CborSerializationResult<T>;
}

/// Decoder of CBOR map
pub trait CborMapDecoder {
    /// Number of entries of the map being decoded (total number of entries, not
    /// remaining). Returns `None` if the map has indefinite size.
    fn size(&self) -> Option<usize>;

    /// Deserialize an entry consisting of a key and value. Returns `None` if
    /// all entries in the map has been deserialized.
    /// The total number of entries that can be deserialized is equal
    /// to [`Self::size`].
    fn deserialize_entry<K: CborDeserialize, V: CborDeserialize>(
        &mut self,
    ) -> CborSerializationResult<Option<(K, V)>> {
        let Some(key) = self.deserialize_key()? else {
            return Ok(None);
        };
        Ok(Some((key, self.deserialize_value()?)))
    }

    /// Deserialize an entry key. Returns `None` if
    /// all entries in the map has been deserialized.
    fn deserialize_key<K: CborDeserialize>(&mut self) -> CborSerializationResult<Option<K>>;

    /// Deserialize an entry value.
    fn deserialize_value<V: CborDeserialize>(&mut self) -> CborSerializationResult<V>;

    /// Skips entry value
    fn skip_value(&mut self) -> CborSerializationResult<()>;
}

/// Decoder of CBOR array
pub trait CborArrayDecoder {
    /// Number of elements in the array being decoded (total number of elements,
    /// not remaining). Returns `None` if the array has indefinite length.
    fn size(&self) -> Option<usize>;

    /// Deserialize an array element. Returns `None` if all
    /// elements in the array has been deserialized.
    /// The total number of elements that can be deserialized is equal
    /// to [`Self::size`].
    fn deserialize_element<T: CborDeserialize>(&mut self) -> CborSerializationResult<Option<T>>;
}

impl<T: CborSerialize> CborSerialize for &T {
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError> {
        CborSerialize::serialize(*self, encoder)
    }
}

impl<T: CborSerialize> CborSerialize for &mut T {
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError> {
        CborSerialize::serialize(*self, encoder)
    }
}

/// CBOR data item type. Corresponds roughly to CBOR major types.
#[derive(Eq, PartialEq, Copy, Clone, Hash, Debug)]
pub enum DataItemType {
    Positive,
    Negative,
    Bytes,
    Text,
    Array,
    Map,
    Tag,
    Simple,
    Float,
    Break,
}

impl DataItemType {
    pub fn from_header(header: Header) -> Self {
        use DataItemType::*;

        match header {
            Header::Positive(_) => Positive,
            Header::Negative(_) => Negative,
            Header::Float(_) => Float,
            Header::Simple(_) => Simple,
            Header::Tag(_) => Tag,
            Header::Break => Break,
            Header::Bytes(_) => Bytes,
            Header::Text(_) => Text,
            Header::Array(_) => Array,
            Header::Map(_) => Map,
        }
    }
}

/// CBOR data item header.
#[derive(PartialEq, Copy, Clone, Debug)]
pub enum DataItemHeader {
    Positive(u64),
    Negative(u64),
    Bytes(Option<usize>),
    Text(Option<usize>),
    Array(Option<usize>),
    Map(Option<usize>),
    Tag(u64),
    Simple(u8),
    Float(f64),
}

impl DataItemHeader {
    pub fn to_type(self) -> DataItemType {
        use DataItemType::*;

        match self {
            DataItemHeader::Positive(_) => Positive,
            DataItemHeader::Negative(_) => Negative,
            DataItemHeader::Bytes(_) => Bytes,
            DataItemHeader::Text(_) => Text,
            DataItemHeader::Array(_) => Array,
            DataItemHeader::Map(_) => Map,
            DataItemHeader::Tag(_) => Tag,
            DataItemHeader::Simple(_) => Simple,
            DataItemHeader::Float(_) => Float,
        }
    }

    pub fn try_from_header(header: Header) -> CborSerializationResult<Self> {
        use DataItemHeader::*;

        Ok(match header {
            Header::Positive(value) => Positive(value),
            Header::Negative(value) => Negative(value),
            Header::Float(value) => Float(value),
            Header::Simple(value) => Simple(value),
            Header::Tag(tag) => Tag(tag),
            Header::Bytes(length) => Bytes(length),
            Header::Text(length) => Text(length),
            Header::Array(length) => Array(length),
            Header::Map(length) => Map(length),
            Header::Break => {
                return Err(anyhow!("Break is not a valid data item header").into());
            }
        })
    }
}

impl<T: CborSerialize> CborSerialize for Vec<T> {
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError> {
        let mut array_encoder = encoder.encode_array()?;
        for item in self {
            array_encoder.serialize_element(item)?
        }
        array_encoder.end()?;
        Ok(())
    }
}

/// Wrapper for serializing slices as arrays.
pub struct ArraySlice<'a, T>(pub &'a [T]);

impl<T: CborSerialize> CborSerialize for ArraySlice<'_, T> {
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError> {
        let mut array_encoder = encoder.encode_array()?;
        for item in self.0 {
            array_encoder.serialize_element(item)?
        }
        array_encoder.end()?;
        Ok(())
    }
}

impl<T: CborDeserialize> CborDeserialize for Vec<T> {
    fn deserialize<C: CborDecoder>(decoder: C) -> CborSerializationResult<Self>
    where
        Self: Sized,
    {
        let mut array_decoder = decoder.decode_array()?;
        let mut vec =
            Vec::with_capacity(cap_capacity::<T>(array_decoder.size().unwrap_or_default()));
        while let Some(element) = array_decoder.deserialize_element()? {
            vec.push(element);
        }

        Ok(vec)
    }
}

impl<K: CborSerialize, V: CborSerialize> CborSerialize for HashMap<K, V> {
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError> {
        let mut map_encoder = encoder.encode_map()?;
        for (key, value) in self.iter() {
            map_encoder.serialize_entry(key, value)?
        }
        map_encoder.end()?;
        Ok(())
    }
}

impl<K: CborDeserialize + Eq + Hash, V: CborDeserialize> CborDeserialize for HashMap<K, V> {
    fn deserialize<C: CborDecoder>(decoder: C) -> CborSerializationResult<Self>
    where
        Self: Sized,
    {
        let mut map_decoder = decoder.decode_map()?;
        let mut map = HashMap::with_capacity(cap_capacity::<(K, V)>(
            map_decoder.size().unwrap_or_default(),
        ));
        while let Some((key, value)) = map_decoder.deserialize_entry()? {
            map.insert(key, value);
        }

        Ok(map)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use concordium_base_derive::{CborDeserialize, CborSerialize};

    use crate::common::cbor::value::Value;
    use std::collections::HashMap;

    /// Struct with named fields encoded as map. Uses field name string literals
    /// as keys.
    #[test]
    fn test_struct_as_map_derived() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {
            field1: u64,
            field2: String,
        }

        let value = TestStruct {
            field1: 3,
            field2: "abcd".to_string(),
        };

        let cbor = cbor_encode(&value);
        assert_eq!(
            hex::encode(&cbor),
            "a2666669656c643103666669656c64326461626364"
        );
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_struct_as_map_derived_camel_case() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {
            field_name: u64,
        }

        let value = TestStruct { field_name: 3 };

        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "a1696669656c644e616d6503");
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_struct_as_map_derived_explicit_keys() {
        const KEY: u64 = 2;

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {
            #[cbor(key = 1)]
            field1: u64,
            #[cbor(key = KEY)]
            field2: String,
            #[cbor(key = "testkey1")]
            field3: String,
        }

        let value = TestStruct {
            field1: 3,
            field2: "abcd".to_string(),
            field3: "abcd".to_string(),
        };

        let cbor = cbor_encode(&value);
        assert_eq!(
            hex::encode(&cbor),
            "a3010302646162636468746573746b6579316461626364"
        );
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_struct_as_map_derived_optional_field() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {
            field1: Option<u64>,
            field2: String,
        }

        let value = TestStruct {
            field1: Some(3),
            field2: "abcd".to_string(),
        };

        let cbor = cbor_encode(&value);
        assert_eq!(
            hex::encode(&cbor),
            "a2666669656c643103666669656c64326461626364"
        );
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);

        let value = TestStruct {
            field1: None,
            field2: "abcd".to_string(),
        };

        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "a1666669656c64326461626364");
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_struct_as_map_derived_unknown_field() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {
            field1: u64,
            field2: String,
        }

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct2 {
            field1: u64,
        }

        let value = TestStruct {
            field1: 3,
            field2: "abcd".to_string(),
        };

        let cbor = cbor_encode(&value);

        let value_decoded: TestStruct2 = cbor_decode_with_options(
            &cbor,
            SerializationOptions::default().unknown_map_keys(UnknownMapKeys::Ignore),
        )
        .unwrap();
        assert_eq!(value_decoded.field1, value.field1);

        let err = cbor_decode_with_options::<TestStruct2>(
            &cbor,
            SerializationOptions::default().unknown_map_keys(UnknownMapKeys::Fail),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unknown map key"), "err: {}", err);
    }

    #[test]
    fn test_struct_as_map_derived_other_field() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {
            field1: u64,
            field2: String,
            #[cbor(key = 3)]
            field3: u64,
        }

        #[derive(Debug, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct2 {
            field1: u64,
            #[cbor(other)]
            unknown: HashMap<MapKey, value::Value>,
        }

        let value = TestStruct {
            field1: 3,
            field2: "abcd".to_string(),
            field3: 5,
        };
        let cbor = cbor_encode(&value);
        let value_decoded: TestStruct2 = cbor_decode(&cbor).unwrap();
        let value_unknown = TestStruct2 {
            field1: 3,
            unknown: [
                (
                    MapKey::Text("field2".to_string()),
                    value::Value::Text("abcd".to_string()),
                ),
                (MapKey::Positive(3), value::Value::Positive(5)),
            ]
            .into_iter()
            .collect(),
        };
        assert_eq!(value_decoded, value_unknown);

        let cbor = cbor_encode(&value_unknown);
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_struct_as_map_derived_empty() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {}

        let value = TestStruct {};

        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "a0");
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_struct_as_array_derived() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct(u64, String);

        let value = TestStruct(3, "abcd".to_string());

        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "82036461626364");
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_struct_as_array_derived_empty() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct();

        let value = TestStruct();

        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "80");
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_struct_as_array_derived_wrong_length() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct(u64, String);

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct2(u64);

        let value = TestStruct(3, "abcd".to_string());

        let cbor = cbor_encode(&value);
        let err = cbor_decode::<TestStruct2>(&cbor).unwrap_err().to_string();
        assert!(err.contains("expected array length 1"), "err: {}", err);
    }

    #[test]
    fn test_struct_derived_transparent_tuple() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(transparent)]
        struct TestStructWrapper(TestStruct);

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {
            field1: u64,
        }

        let value = TestStructWrapper(TestStruct { field1: 3 });

        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "a1666669656c643103");
        let value_decoded: TestStructWrapper = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_struct_derived_transparent_named() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(transparent)]
        struct TestStructWrapper {
            field1: TestStruct,
        }

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {
            field1: u64,
        }

        let value = TestStructWrapper {
            field1: TestStruct { field1: 3 },
        };

        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "a1666669656c643103");
        let value_decoded: TestStructWrapper = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_struct_tag_derived_map() {
        const TAG: u64 = 39999;

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tag = TAG)]
        struct TestStruct {
            field1: u64,
        }

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tag = 39998)]
        struct TestStruct2 {
            field1: u64,
        }

        let value = TestStruct { field1: 3 };

        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "d99c3fa1666669656c643103");
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);

        let err = cbor_decode::<TestStruct2>(&cbor).unwrap_err().to_string();
        assert!(err.contains("expected tag 39998"), "err: {}", err);
    }

    #[test]
    fn test_derived_tag_counts_towards_nesting_limit() {
        #[derive(Debug, PartialEq, CborDeserialize)]
        #[cbor(transparent, tag = 42)]
        struct TaggedValue(Value);

        let cbor = [0xd8, 42, 0xc0, 0]; // 42(0(0))
        let options = SerializationOptions::default().max_nesting_depth(2);
        assert!(cbor_decode_with_options::<TaggedValue>(cbor, options).is_ok());

        let options = SerializationOptions::default().max_nesting_depth(1);
        assert!(cbor_decode_with_options::<TaggedValue>(cbor, options).is_err());
    }

    #[test]
    fn test_struct_tag_derived_transparent() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(transparent, tag = 39999)]
        struct TestStructWrapper(TestStruct);

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(transparent, tag = 39998)]
        struct TestStructWrapper2(TestStruct);

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {
            field1: u64,
        }

        let value = TestStructWrapper(TestStruct { field1: 3 });

        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "d99c3fa1666669656c643103");
        let value_decoded: TestStructWrapper = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);

        let err = cbor_decode::<TestStructWrapper2>(&cbor)
            .unwrap_err()
            .to_string();
        assert!(err.contains("expected tag 39998"), "err: {}", err);
    }

    #[test]
    fn test_struct_default_derived() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        struct TestStruct {
            field1: u64,
            #[cbor(default = 5)]
            field2: u64,
        }

        let value = TestStruct {
            field1: 3,
            field2: 5,
        };

        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "a1666669656c643103");
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);

        let value2 = TestStruct {
            field1: 5,
            field2: 6,
        };
        let cbor = cbor_encode(&value2);
        assert_eq!(hex::encode(&cbor), "a2666669656c643105666669656c643206");
        let value_decoded: TestStruct = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value2);
    }

    #[test]
    fn test_enum_as_map_derived() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(map)]
        enum TestEnum {
            Var1(u64),
            Var2(String),
        }

        let value = TestEnum::Var1(3);
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "a1647661723103");
        let value_decoded: TestEnum = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);

        let value = TestEnum::Var2("abcd".to_string());
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "a164766172326461626364");
        let value_decoded: TestEnum = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_enum_as_map_derived_unknown_key() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(map)]
        enum TestEnum {
            Var1(u64),
            Var2(String),
        }

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(map)]
        enum TestEnum2 {
            Var1(u64),
        }

        let value = TestEnum::Var2("abcd".to_string());
        let cbor = cbor_encode(&value);
        let err = cbor_decode::<TestEnum2>(&cbor).unwrap_err().to_string();
        assert!(
            err.contains("unknown map key") && err.contains("var2"),
            "err: {}",
            err
        );
    }

    #[test]
    fn test_enum_as_map_derived_other_variant() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(map)]
        enum TestEnum {
            Var1(u64),
            Var2(String),
        }

        #[derive(Debug, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(map)]
        enum TestEnum2 {
            Var1(u64),
            #[cbor(other)]
            Unknown(MapKey, value::Value),
        }

        let value = TestEnum::Var2("abcd".to_string());
        let cbor = cbor_encode(&value);
        let value_decoded: TestEnum2 = cbor_decode(&cbor).unwrap();
        let value_unknown = TestEnum2::Unknown(
            MapKey::Text("var2".to_string()),
            value::Value::Text("abcd".to_string()),
        );
        assert_eq!(value_decoded, value_unknown);

        let cbor = cbor_encode(&value_unknown);
        let value_decoded: TestEnum = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_enum_as_map_derived_upward_known() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(map)]
        enum TestEnum {
            Var1(u64),
            Var2(String),
        }

        let value = CborMaybeKnown::Known(TestEnum::Var1(3));
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "a1647661723103");
        let value_decoded: CborMaybeKnown<TestEnum> = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_enum_as_map_derived_upward_unknown() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(map)]
        enum TestEnum {
            Var1(u64),
            Var2(String),
        }

        #[derive(Debug, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(map)]
        enum TestEnum2 {
            Var1(u64),
        }

        // test decode unknown variant
        let value = CborMaybeKnown::Known(TestEnum::Var2("abcd".to_string()));
        let cbor = cbor_encode(&value);
        let value_decoded: CborMaybeKnown<TestEnum2> = cbor_decode(&cbor).unwrap();
        let value_unknown = CborMaybeKnown::Unknown(Value::Map(vec![(
            Value::Text("var2".to_string()),
            Value::Text("abcd".to_string()),
        )]));
        assert_eq!(value_decoded, value_unknown);

        // test encode unknown variant and decode it in a type where it is known
        let cbor = cbor_encode(&value_unknown);
        let value_decoded: CborMaybeKnown<TestEnum> = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_enum_as_tagged_derived() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tagged)]
        enum TestEnum {
            #[cbor(tag = 39991)]
            Var1(u64),
            #[cbor(tag = 39992)]
            Var2(String),
        }

        let value = TestEnum::Var1(3);
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "d99c3703");
        let value_decoded: TestEnum = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);

        let value = TestEnum::Var2("abcd".to_string());
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "d99c386461626364");
        let value_decoded: TestEnum = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_derived_tagged_enum_counts_towards_nesting_limit() {
        #[derive(Debug, PartialEq, CborDeserialize)]
        #[cbor(tagged)]
        enum TaggedValue {
            #[cbor(tag = 42)]
            Value(Value),
        }

        let cbor = [0xd8, 42, 0xc0, 0]; // 42(0(0))
        let options = SerializationOptions::default().max_nesting_depth(2);
        assert!(cbor_decode_with_options::<TaggedValue>(cbor, options).is_ok());

        let options = SerializationOptions::default().max_nesting_depth(1);
        assert!(cbor_decode_with_options::<TaggedValue>(cbor, options).is_err());
    }

    #[test]
    fn test_enum_as_tagged_derived_untagged_variant() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tagged)]
        enum TestEnum {
            #[cbor(tag = 39991)]
            Var1(u64),
            Var2(String),
        }

        let value = TestEnum::Var1(3);
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "d99c3703");
        let value_decoded: TestEnum = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);

        let value = TestEnum::Var2("abcd".to_string());
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "6461626364");
        let value_decoded: TestEnum = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_enum_as_tagged_derived_other_variant() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tagged)]
        enum TestEnum {
            #[cbor(tag = 39991)]
            Var1(u64),
            #[cbor(tag = 39992)]
            Var2(String),
            Var3(String),
        }

        #[derive(Debug, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tagged)]
        enum TestEnum2 {
            #[cbor(tag = 39991)]
            Var1(u64),
            #[cbor(other)]
            Unknown(u64, value::Value),
            Var3(String),
        }

        let value = TestEnum::Var2("abcd".to_string());
        let cbor = cbor_encode(&value);
        let value_decoded: TestEnum2 = cbor_decode(&cbor).unwrap();
        let value_unknown = TestEnum2::Unknown(39992, value::Value::Text("abcd".to_string()));
        assert_eq!(value_decoded, value_unknown);

        let cbor = cbor_encode(&value_unknown);
        let value_decoded: TestEnum = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_enum_as_tagged_derived_unknown_tag() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tagged)]
        enum TestEnum {
            #[cbor(tag = 39991)]
            Var1(u64),
            #[cbor(tag = 39992)]
            Var2(String),
            Var3(String),
        }

        #[derive(Debug, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tagged)]
        enum TestEnum2 {
            #[cbor(tag = 39991)]
            Var1(u64),
            Var3(String),
        }

        let value = TestEnum::Var2("abcd".to_string());
        let cbor = cbor_encode(&value);
        let err = cbor_decode::<TestEnum2>(&cbor).unwrap_err().to_string();
        assert!(
            err.contains("not among declared variants") && err.contains("39992"),
            "err: {}",
            err
        );
    }

    #[test]
    fn test_enum_as_tagged_derived_upward_known() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tagged)]
        enum TestEnum {
            #[cbor(tag = 39991)]
            Var1(u64),
            #[cbor(tag = 39992)]
            Var2(String),
        }

        let value = CborMaybeKnown::Known(TestEnum::Var1(3));
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "d99c3703");
        let value_decoded: CborMaybeKnown<TestEnum> = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_enum_as_tagged_derived_upward_unknown() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tagged)]
        enum TestEnum {
            #[cbor(tag = 39991)]
            Var1(u64),
            #[cbor(tag = 39992)]
            Var2(String),
        }

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tagged)]
        enum TestEnum2 {
            #[cbor(tag = 39991)]
            Var1(u64),
        }

        // test decode unknown variant
        let value = CborMaybeKnown::Known(TestEnum::Var2("abcd".to_string()));
        let cbor = cbor_encode(&value);
        let value_decoded: CborMaybeKnown<TestEnum2> = cbor_decode(&cbor).unwrap();
        let value_unknown =
            CborMaybeKnown::Unknown(Value::Tag(39992, Box::new(Value::Text("abcd".to_string()))));
        assert_eq!(value_decoded, value_unknown);

        // test encode unknown variant and decode it in a type where it is known
        let cbor = cbor_encode(&value_unknown);
        let value_decoded: CborMaybeKnown<TestEnum> = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    #[test]
    fn test_enum_as_tagged_derived_peek_tag() {
        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(tagged)]
        enum TestEnum {
            #[cbor(tag = 39991)]
            Var1(u64),
            #[cbor(peek_tag = 39992)]
            Var2(TaggedStruct),
            Var3(String),
        }

        #[derive(Debug, Eq, PartialEq, CborSerialize, CborDeserialize)]
        #[cbor(transparent, tag = 39992)]
        struct TaggedStruct(String);

        let value = TestEnum::Var1(3);
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "d99c3703");
        let value_decoded: TestEnum = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);

        let value = TestEnum::Var2(TaggedStruct("abcd".to_string()));
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "d99c386461626364");
        let value_decoded: TestEnum = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    /// Test serializing slice as array using [`ArraySlice`].
    #[test]
    fn test_array_slice() {
        let array_slice = ArraySlice(&[1u8, 2u8]);

        let cbor = cbor_encode(&array_slice);
        assert_eq!(hex::encode(&cbor), "820102");
    }

    #[test]
    fn test_vec() {
        let vec = vec![1, 2, 3, 4, 5];

        let cbor = cbor_encode(&vec);
        assert_eq!(hex::encode(&cbor), "850102030405");
        let bytes_decoded: Vec<u64> = cbor_decode(&cbor).unwrap();
        assert_eq!(bytes_decoded, vec);
    }

    #[test]
    fn test_vec_empty() {
        let vec: Vec<u64> = vec![];

        let cbor = cbor_encode(&vec);
        assert_eq!(hex::encode(&cbor), "80");
        let bytes_decoded: Vec<u64> = cbor_decode(&cbor).unwrap();
        assert_eq!(bytes_decoded, vec);
    }

    #[test]
    fn test_vec_indefinite_length() {
        let vec = vec![1, 2];

        let cbor = hex::decode("9f0102ff").unwrap();
        let bytes_decoded: Vec<u64> = cbor_decode(&cbor).unwrap();
        assert_eq!(bytes_decoded, vec);
    }

    /// Test huge array size.
    /// Test that we don't try to allocate memory of the size.
    #[test]
    fn test_vec_huge_length() {
        let cbor = hex::decode("9b00ffffffffffffff0102").unwrap();
        let err = cbor_decode::<Vec<u64>>(&cbor).unwrap_err();
        assert!(
            err.to_string().contains("failed to fill whole buffer"),
            "message: {err}"
        );
    }

    #[test]
    fn test_map() {
        let map: HashMap<u64, u64> = [(1, 2), (3, 4)].into_iter().collect();

        let cbor = cbor_encode(&map);
        assert_eq!(hex::encode(&cbor), "a201020304");
        let bytes_decoded: HashMap<u64, u64> = cbor_decode(&cbor).unwrap();
        assert_eq!(bytes_decoded, map);
    }

    /// Test huge map size.
    /// Test that we don't try to allocate memory of the size.
    #[test]
    fn test_map_huge_length() {
        let cbor = hex::decode("bb00ffffffffffffff01020304").unwrap();
        let err = cbor_decode::<HashMap<u64, u64>>(&cbor).unwrap_err();
        assert!(
            err.to_string().contains("failed to fill whole buffer"),
            "message: {err}"
        );
    }

    #[test]
    fn test_map_empty() {
        let map: HashMap<u64, u64> = [].into_iter().collect();

        let cbor = cbor_encode(&map);
        assert_eq!(hex::encode(&cbor), "a0");
        let bytes_decoded: HashMap<u64, u64> = cbor_decode(&cbor).unwrap();
        assert_eq!(bytes_decoded, map);
    }

    #[test]
    fn test_map_indefinite_length() {
        let map: HashMap<u64, u64> = [(1, 2), (3, 4)].into_iter().collect();

        let cbor = hex::decode("bf01020304ff").unwrap();
        let bytes_decoded: HashMap<u64, u64> = cbor_decode(&cbor).unwrap();
        assert_eq!(bytes_decoded, map);
    }

    #[test]
    fn test_option() {
        let value = Some(3u64);
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "03");
        let value_decoded: Option<u64> = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);

        let value = None;
        let cbor = cbor_encode(&value);
        assert_eq!(hex::encode(&cbor), "f6");
        let value_decoded: Option<u64> = cbor_decode(&cbor).unwrap();
        assert_eq!(value_decoded, value);
    }

    /// Test `cap_capacity`
    #[test]
    fn test_cap_capacity() {
        assert_eq!(cap_capacity::<u32>(0), 0);
        assert_eq!(cap_capacity::<u32>(100), 100);
        // `u32` has size 4 as such `cap_capacity` will return: 4096 / 4 = 1024
        assert_eq!(cap_capacity::<u32>(5000), 1024);
        assert_eq!(cap_capacity::<()>(10), 10);
    }

    /// Test that `cbor_decode` fails if there is remaining data
    #[test]
    fn test_remaining_data() {
        let cbor = hex::decode("f4f4").unwrap();
        let err = cbor_decode::<bool>(&cbor).unwrap_err().to_string();
        assert!(err.contains("data remaining after parse"), "err: {}", err);
    }
}
