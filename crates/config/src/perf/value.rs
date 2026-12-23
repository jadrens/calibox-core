use std::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error, IntoDeserializer, Visitor},
};

/// A field that is `profile`, so that the profile decides, or has a value of its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProfileOr<T> {
    #[default]
    Profile,
    Set(T),
}

impl<T> ProfileOr<T> {
    /// Returns the value, or `default` from the profile.
    pub fn unwrap_or(self, default: T) -> T {
        match self {
            Self::Profile => default,
            Self::Set(value) => value,
        }
    }
}

impl<T: Serialize> Serialize for ProfileOr<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Profile => serializer.serialize_str("profile"),
            Self::Set(value) => value.serialize(serializer),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ProfileOr<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ProfileOrVisitor(PhantomData))
    }
}

struct ProfileOrVisitor<T>(PhantomData<T>);

impl<T> ProfileOrVisitor<T> {
    fn set<'de, E: Error>(value: impl IntoDeserializer<'de, E>) -> Result<ProfileOr<T>, E>
    where
        T: Deserialize<'de>,
    {
        T::deserialize(value.into_deserializer())
            .map(ProfileOr::Set)
            .map_err(|e: E| E::custom(format_args!("{e}, or `profile`")))
    }
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for ProfileOrVisitor<T> {
    type Value = ProfileOr<T>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("`profile` or a value")
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
        if value == "profile" {
            return Ok(ProfileOr::Profile);
        }
        Self::set(value)
    }

    fn visit_bool<E: Error>(self, value: bool) -> Result<Self::Value, E> {
        Self::set(value)
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<Self::Value, E> {
        Self::set(value)
    }

    fn visit_i64<E: Error>(self, value: i64) -> Result<Self::Value, E> {
        Self::set(value)
    }

    fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
        Ok(ProfileOr::Profile)
    }
}
