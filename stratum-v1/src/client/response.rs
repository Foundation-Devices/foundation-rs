// SPDX-FileCopyrightText: © 2024 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::limits::{check_max, EXTRANONCE2_SIZE_MAX};
use crate::{Error, Extensions, Field, Info, Result, VersionRolling};
#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};
use faster_hex::hex_decode;
#[cfg(not(feature = "alloc"))]
use heapless::{String, Vec};
use serde::{Deserialize, Deserializer};

pub(crate) fn parse_id(resp: &[u8]) -> Result<Option<u64>> {
    #[derive(Debug, Deserialize)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    struct IdOnly {
        id: Option<u64>,
    }
    let id = serde_json_core::from_slice::<IdOnly>(resp)?.0.id;
    match id {
        None => Ok(None),
        Some(id) => Ok(Some(id)),
    }
}

///Response representation.
///
///When omitting `id`, it shall be serialized as `null` and means you're unable to identify `id` of
///`Request`.
///Note that JSON-RPCv2 specifies that `id` must be always present, therefore you're encouraged to
///treat missing `id` as error, unless response is error itself, in which case it might be
///indication that server treats request as invalid (e.g. unable to parse request's id).
///
///`jsonrpc` may be omitted during deserialization and defaults to v2.
///
///Type parameters:
///
///- `R`  - Type of payload for successful response
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Response<R> {
    ///An identifier established by the Client.
    ///
    ///If not present, it is sent in response to invalid request (e.g. unable to recognize id).
    ///
    ///Must be present always, so `None` is serialized as `null`
    pub id: Option<u64>,

    ///Content of response, depending on whether it is success or failure.
    pub payload: Result<R>,
}

impl<'de, R: Deserialize<'de>> Deserialize<'de> for Response<R> {
    fn deserialize<D: Deserializer<'de>>(der: D) -> core::result::Result<Self, D::Error> {
        use core::marker::PhantomData;
        use serde::de::{self, Visitor};

        #[derive(Debug, Deserialize)]
        #[cfg_attr(feature = "defmt", derive(defmt::Format))]
        struct RespErr(isize, tstring!(32), Option<tstring!(32)>);

        impl From<RespErr> for Error {
            fn from(err: RespErr) -> Self {
                Error::Pool {
                    code: err.0,
                    message: err.1,
                    detail: err.2,
                }
            }
        }

        struct MapVisit<R>(PhantomData<R>);

        enum Key {
            Result,
            Error,
            Id,
            // Pools add their own fields, such as `difficulty`, and some send
            // the standard `jsonrpc`.
            Unknown,
        }

        struct KeyVisitor;

        impl<'a> Visitor<'a> for KeyVisitor {
            type Value = Key;

            #[inline]
            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("Key must be a string")
            }

            #[inline]
            fn visit_str<E: serde::de::Error>(
                self,
                text: &str,
            ) -> core::result::Result<Self::Value, E> {
                if text.eq_ignore_ascii_case("result") {
                    Ok(Key::Result)
                } else if text.eq_ignore_ascii_case("error") {
                    Ok(Key::Error)
                } else if text.eq_ignore_ascii_case("id") {
                    Ok(Key::Id)
                } else {
                    Ok(Key::Unknown)
                }
            }
        }

        impl<'a> Deserialize<'a> for Key {
            #[inline]
            fn deserialize<D: Deserializer<'a>>(des: D) -> core::result::Result<Self, D::Error> {
                des.deserialize_str(KeyVisitor)
            }
        }

        impl<'de, R: Deserialize<'de>> Visitor<'de> for MapVisit<R> {
            type Value = Response<R>;

            #[inline]
            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("Object resembling JSON-RPC response type")
            }

            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> core::result::Result<Self::Value, A::Error> {
                //Normally you'd use unitialized struct, but it is highly unlikely to guarantee
                //safety of field-by-field initialization
                let mut result = None;
                let mut id = None;

                while let Some(key) = map.next_key::<Key>()? {
                    match key {
                        //If for some reason user wishes to convey success with NULL, we need to respect that.
                        //This cannot be the case for error as its format is well defined
                        //And while spec does say `result` field MUST be object, theoretically NULL should qualify too.
                        //This is hack because bitch cannot have specialization stabilized forever
                        Key::Result if core::mem::size_of::<R>() == 0 => {
                            // Error has priority over Result, if both exist Result is ignored
                            if result.is_none() {
                                result = Some(Ok(map.next_value::<R>()?));
                            }
                        }
                        Key::Result => {
                            match map.next_value::<Option<R>>()? {
                                Some(value) => {
                                    // Error has priority over Result, if both exist Result is ignored
                                    if result.is_none() {
                                        result = Some(Ok(value));
                                    }
                                }
                                None => continue,
                            }
                        }
                        Key::Error => match map.next_value::<Option<RespErr>>()? {
                            Some(error) => {
                                // Error has priority over Result, if both exist Result is ignored
                                result = Some(Err(error));
                            }
                            None => continue,
                        },
                        Key::Id => {
                            id = map.next_value::<Option<u64>>()?;
                        }
                        Key::Unknown => {
                            map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                Ok(Self::Value {
                    payload: match result {
                        Some(payload) => payload.map_err(|e| e.into()),
                        None => {
                            return Err(serde::de::Error::custom(
                                "JSON-RPC Response is missing either result or error field.",
                            ));
                        }
                    },
                    id,
                })
            }
        }

        der.deserialize_map(MapVisit(PhantomData))
    }
}

pub(crate) fn parse_configure(resp: &[u8]) -> Result<Extensions> {
    #[derive(Debug, Deserialize)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct ConfigureRespRaw {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "version-rolling")]
        pub version_rolling: Option<bool>,

        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "version-rolling.mask")]
        pub version_rolling_mask: Option<tstring!(8)>,

        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "version-rolling.min-bit-count")]
        pub version_rolling_min_bit_count: Option<u8>,

        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "minimum-difficulty")]
        pub minimum_difficulty: Option<bool>,

        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "minimum-difficulty.value")]
        pub minimum_difficulty_value: Option<u32>,

        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "subscribe-extranonce")]
        pub subscribe_extranonce: Option<bool>,

        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "info")]
        pub info: Option<bool>,

        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "info.connection-url")]
        pub info_connection_url: Option<tstring!(32)>,

        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "info.hw-version")]
        pub info_hw_version: Option<tstring!(32)>,

        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "info.sw-version")]
        pub info_sw_version: Option<tstring!(32)>,

        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(rename = "info.hw-id")]
        pub info_hw_id: Option<tstring!(32)>,
    }

    impl TryFrom<ConfigureRespRaw> for Extensions {
        type Error = Error;

        fn try_from(raw: ConfigureRespRaw) -> Result<Self> {
            Ok(Extensions {
                version_rolling: if raw.version_rolling.is_some_and(|v| v) {
                    Some(VersionRolling {
                        mask: if raw.version_rolling_mask.is_some() {
                            let mut v = [0; 4];
                            hex_decode(raw.version_rolling_mask.unwrap().as_bytes(), &mut v)?;
                            Some(u32::from_be_bytes(v))
                        } else {
                            None
                        },
                        min_bit_count: raw.version_rolling_min_bit_count,
                    })
                } else {
                    None
                },
                minimum_difficulty: if raw.minimum_difficulty.is_some_and(|v| v) {
                    raw.minimum_difficulty_value
                } else {
                    None
                },
                subscribe_extranonce: if raw.subscribe_extranonce.is_some_and(|v| v) {
                    Some(())
                } else {
                    None
                },
                info: if raw.info.is_some_and(|v| v) {
                    Some(Info {
                        connection_url: raw.info_connection_url,
                        hw_version: raw.info_hw_version,
                        sw_version: raw.info_sw_version,
                        hw_id: raw.info_hw_id,
                    })
                } else {
                    None
                },
            })
        }
    }

    serde_json_core::from_slice::<Response<ConfigureRespRaw>>(resp)?
        .0
        .payload
        .map_err(|_| Error::RpcOther)?
        .try_into()
}

#[cfg(feature = "alloc")]
pub type Subscription = Vec<String>;
#[cfg(not(feature = "alloc"))]
pub type Subscription = Vec<tstring!(32), 2>;

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ConnectResp {
    #[cfg(feature = "alloc")]
    pub subscriptions: Vec<Subscription>,
    #[cfg(not(feature = "alloc"))]
    pub subscriptions: Vec<Subscription, 2>,
    pub extranonce1: tvec!(u8, 8),
    pub extranonce2_size: usize,
}

pub(crate) fn parse_connect(resp: &[u8]) -> Result<ConnectResp> {
    #[derive(Debug, Deserialize)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    struct ConnectRespRaw(
        // Subscriptions details - 2-tuple with name of subscribed notification and subscription ID. Theoretically it may be used for unsubscribing, but obviously miners won't use it.
        #[cfg(feature = "alloc")] Vec<Vec<String>>,
        #[cfg(not(feature = "alloc"))] Vec<Vec<String<32>, 2>, 2>,
        // Extranonce1 - Hex-encoded, per-connection unique string which will be used for coinbase serialization later. Keep it safe!
        tstring!(16),
        // Extranonce2_size - Represents expected length of extranonce2 which will be generated by the miner.
        usize,
    );

    impl TryFrom<ConnectRespRaw> for ConnectResp {
        type Error = Error;

        fn try_from(raw: ConnectRespRaw) -> Result<Self> {
            // The pool picks this count and it later sizes the extranonce2 buffer.
            check_max(Field::Extranonce2Size, raw.2, EXTRANONCE2_SIZE_MAX)?;

            Ok(Self {
                subscriptions: raw.0,
                extranonce1: {
                    #[cfg(feature = "alloc")]
                    // v.resize(raw.1.len() / 2, 0);
                    let mut v = vec![0; raw.1.len() / 2];
                    #[cfg(not(feature = "alloc"))]
                    let mut v = Vec::new();
                    #[cfg(not(feature = "alloc"))]
                    v.resize(raw.1.len() / 2, 0).map_err(|_| Error::VecFull)?;
                    hex_decode(raw.1.as_bytes(), v.as_mut_slice())?;
                    v
                },
                extranonce2_size: raw.2,
            })
        }
    }

    serde_json_core::from_slice::<Response<ConnectRespRaw>>(resp)?
        .0
        .payload?
        .try_into()
}

pub(crate) fn parse_authorize(resp: &[u8]) -> Result<bool> {
    serde_json_core::from_slice::<Response<bool>>(resp)?
        .0
        .payload
}

#[cfg(feature = "suggest-difficulty-request")]
pub(crate) fn parse_suggest_difficulty(resp: &[u8]) -> Result<bool> {
    serde_json_core::from_slice::<Response<bool>>(resp)?
        .0
        .payload
}

pub(crate) fn parse_submit(resp: &[u8]) -> Result<bool> {
    serde_json_core::from_slice::<Response<bool>>(resp)?
        .0
        .payload
}

#[cfg(test)]
mod tests {
    #[cfg(not(feature = "alloc"))]
    use core::str::FromStr;
    #[cfg(not(feature = "alloc"))]
    use heapless::Vec;

    use super::*;

    extern crate std;

    #[test]
    fn test_parse_id() {
        let resp = br#"{"id": 1, "result": [ [ ["mining.set_difficulty", "b4b6693b72a50c7116db18d6497cac52"], ["mining.notify", "ae6812eb4cd7735a302a8a9dd95cf71f"]], "08000002", 4], "error": null}"#;
        assert_eq!(parse_id(resp), Ok(Some(1)));

        let resp =
            br#"{"error":null,"id":2,"result":[[["mining.notify","e26e1928"]],"e26e1928",4]}"#;
        assert_eq!(parse_id(resp), Ok(Some(2)));

        let resp = br#"{ "id": null, "method": "mining.set_difficulty", "params": [2]}"#;
        assert_eq!(parse_id(resp), Ok(None));

        let resp = br#"{ "id": "ab", "method": "mining.set_difficulty", "params": [2]}"#;
        assert_eq!(
            parse_id(resp),
            Err(Error::JsonError(serde_json_core::de::Error::InvalidType))
        );
    }

    #[test]
    fn test_parse_configure() {
        let resp = br#"{"error": null,"id": 1,"result": {"version-rolling": true,"version-rolling.mask": "18000000","minimum-difficulty": true}}"#;
        assert_eq!(
            parse_configure(resp),
            Ok(Extensions {
                version_rolling: Some(VersionRolling {
                    mask: Some(0x1800_0000),
                    min_bit_count: None
                }),
                minimum_difficulty: None,
                subscribe_extranonce: None,
                info: None,
            })
        );
    }

    #[test]
    fn test_parse_connect() {
        let resp = br#"{"id": 1, "result": [ [ ["mining.set_difficulty", "b4b6693b72a50c7116db18d6497cac52"], ["mining.notify", "ae6812eb4cd7735a302a8a9dd95cf71f"]], "08000002", 4], "error": null}"#;
        #[cfg(feature = "alloc")]
        let subs = vec![
            vec![
                String::from("mining.set_difficulty"),
                String::from("b4b6693b72a50c7116db18d6497cac52"),
            ],
            vec![
                String::from("mining.notify"),
                String::from("ae6812eb4cd7735a302a8a9dd95cf71f"),
            ],
        ];
        #[cfg(not(feature = "alloc"))]
        let subs = {
            let mut subs = Vec::new();
            let mut sub = Vec::new();
            sub.push(hstring!(32, "mining.set_difficulty")).unwrap();
            sub.push(hstring!(32, "b4b6693b72a50c7116db18d6497cac52"))
                .unwrap();
            subs.push(sub).unwrap();
            let mut sub = Vec::new();
            sub.push(hstring!(32, "mining.notify")).unwrap();
            sub.push(hstring!(32, "ae6812eb4cd7735a302a8a9dd95cf71f"))
                .unwrap();
            subs.push(sub).unwrap();
            subs
        };
        #[cfg(feature = "alloc")]
        let extranonce1 = vec![0x08, 0x00, 0x00, 0x02];
        #[cfg(not(feature = "alloc"))]
        let extranonce1 = {
            let mut extranonce1 = Vec::new();
            extranonce1
                .extend_from_slice(&[0x08, 0x00, 0x00, 0x02])
                .unwrap();
            extranonce1
        };
        assert_eq!(
            parse_connect(resp),
            Ok(ConnectResp {
                subscriptions: subs,
                extranonce1,
                extranonce2_size: 4,
            })
        );

        let resp = br#"{"id":2,"result":[[["mining.set_difficulty","1"],["mining.notify","1"]],"00",6],"error":null}"#;
        #[cfg(feature = "alloc")]
        let subs = vec![
            vec![String::from("mining.set_difficulty"), String::from("1")],
            vec![String::from("mining.notify"), String::from("1")],
        ];
        #[cfg(not(feature = "alloc"))]
        let subs = {
            let mut subs = Vec::new();
            let mut sub = Vec::new();
            sub.push(hstring!(32, "mining.set_difficulty")).unwrap();
            sub.push(hstring!(32, "1")).unwrap();
            subs.push(sub).unwrap();
            let mut sub = Vec::new();
            sub.push(hstring!(32, "mining.notify")).unwrap();
            sub.push(hstring!(32, "1")).unwrap();
            subs.push(sub).unwrap();
            subs
        };
        assert_eq!(
            parse_connect(resp),
            Ok(ConnectResp {
                subscriptions: subs,
                extranonce1: hvec!(u8, 8, [0x00]),
                extranonce2_size: 6,
            })
        );

        let resp =
            br#"{"id":2,"error":null,"result":[[["mining.notify","e26e1928"]],"e26e1928",4]}"#;
        #[cfg(feature = "alloc")]
        let subs = vec![vec![
            String::from("mining.notify"),
            String::from("e26e1928"),
        ]];
        #[cfg(not(feature = "alloc"))]
        let subs = {
            let mut subs = Vec::new();
            let mut sub = Vec::new();
            sub.push(hstring!(32, "mining.notify")).unwrap();
            sub.push(hstring!(32, "e26e1928")).unwrap();
            subs.push(sub).unwrap();
            subs
        };
        assert_eq!(
            parse_connect(resp),
            Ok(ConnectResp {
                subscriptions: subs,
                extranonce1: hvec!(u8, 8, [0xe2, 0x6e, 0x19, 0x28]),
                extranonce2_size: 4,
            })
        );

        let resp = br#"{"id": 10, "result": null, "error": [20, "Other/Unknown", null]}"#;
        assert_eq!(
            parse_connect(resp),
            Err(Error::Pool {
                code: 20,
                message: hstring!(32, "Other/Unknown"),
                detail: None
            })
        );
    }

    /// Pools add fields of their own to a response. They used to fail the whole
    /// response: Mining-Dutch sends `difficulty` with every submit reply, so no
    /// share was ever counted there.
    #[test]
    fn test_unknown_keys_are_ignored() {
        // Mining-Dutch
        let resp = br#"{"id":5,"result":true,"error":null,"difficulty":1000}"#;
        assert_eq!(parse_submit(resp), Ok(true));
        let resp =
            br#"{"id":5,"result":null,"error":[20,"ntime out of range",null],"difficulty":1000}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 20,
                message: hstring!(32, "ntime out of range"),
                detail: None
            })
        );

        let resp = br#"{"jsonrpc":"2.0","id":2,"result":true,"error":null}"#;
        assert_eq!(parse_authorize(resp), Ok(true));
        let resp = br#"{"id":1,"error":null,"jsonrpc":"2.0","result":[[["mining.notify","1"]],"e26e1928",4]}"#;
        assert_eq!(parse_connect(resp).unwrap().extranonce2_size, 4);

        // Whatever the value is, and wherever the key comes. The names of the
        // known keys have no meaning inside an ignored value.
        for value in [
            "null",
            "false",
            "-1.5e3",
            r#""a \"quoted\" } string""#,
            "[]",
            "{}",
            r#"[1,[2,{"id":9}],"]"]"#,
            r#"{"id":9,"result":false,"error":[1,"no",null]}"#,
        ] {
            for resp in [
                std::format!(r#"{{"x":{value},"id":5,"result":true,"error":null}}"#),
                std::format!(r#"{{"id":5,"x":{value},"result":true,"error":null}}"#),
                std::format!(r#"{{"id":5,"result":true,"error":null,"x":{value}}}"#),
            ] {
                assert_eq!(parse_submit(resp.as_bytes()), Ok(true), "{resp}");
            }
        }

        // An ignored key does not stand in for a missing result.
        assert!(parse_submit(br#"{"id":5,"difficulty":1000}"#).is_err());
    }

    /// Any serde error message over 64 bytes used to panic inside
    /// `serde-json-core`'s error formatting, enabled by its
    /// `custom-error-messages` feature. A result that is too short gets there:
    /// the message names the expected type.
    #[test]
    fn test_long_deserializer_error_does_not_panic() {
        let resp = br#"{"id":1,"error":null,"result":[]}"#;
        assert!(parse_connect(resp).is_err());
    }

    /// The pool picks `extranonce2_size`, and it drives a resize of the
    /// extranonce2 buffer, so anything over the buffer's capacity is refused
    /// at the parser rather than at the allocator.
    #[test]
    fn test_parse_connect_oversized_extranonce2_size() {
        let resp =
            br#"{"id":2,"error":null,"result":[[["mining.notify","e26e1928"]],"e26e1928",9]}"#;
        assert_eq!(
            parse_connect(resp),
            Err(Error::FieldTooLarge {
                field: Field::Extranonce2Size,
                max: EXTRANONCE2_SIZE_MAX,
                actual: 9,
            })
        );

        let resp = br#"{"id":2,"error":null,"result":[[["mining.notify","e26e1928"]],"e26e1928",18446744073709551615]}"#;
        assert_eq!(
            parse_connect(resp),
            Err(Error::FieldTooLarge {
                field: Field::Extranonce2Size,
                max: EXTRANONCE2_SIZE_MAX,
                actual: usize::MAX,
            })
        );
    }

    #[test]
    fn test_parse_authorize() {
        let resp = br#"{"id": 2, "result": true, "error": null}"#;
        assert_eq!(parse_authorize(resp), Ok(true));

        let resp = br#"{"id":3,"result":true,"error":null}"#;
        assert_eq!(parse_authorize(resp), Ok(true));

        let resp = br#"{"id": 10, "result": null, "error": [25, "Not subscribed", null]}"#;
        assert_eq!(
            parse_authorize(resp),
            Err(Error::Pool {
                code: 25,
                message: hstring!(32, "Not subscribed"),
                detail: None
            })
        );

        // Public-Pool
        let resp =
            br#"{"id":3,"result":null,"error":[20,"Authorization validation error",", slush"]}"#;
        assert_eq!(
            parse_authorize(resp),
            Err(Error::Pool {
                code: 20,
                message: hstring!(32, "Authorization validation error"),
                detail: Some(hstring!(32, ", slush")),
            })
        );

        // Braiins Pool
        let resp = br#"{"id":3,"result":false,"error":null}"#;
        assert_eq!(parse_authorize(resp), Ok(false));
    }

    #[test]
    fn test_parse_submit() {
        let resp = br#"{"id": 2, "result": true, "error": null}"#;
        assert_eq!(parse_submit(resp), Ok(true));

        // Public-Pool
        let resp = br#"{"id":5,"result":null,"error":[23,"Difficulty too low",""]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 23,
                message: hstring!(32, "Difficulty too low"),
                detail: Some(hstring!(32, ""))
            })
        );
        let resp = br#"{"id":84,"result":null,"error":[21,"Job not found",""]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 21,
                message: hstring!(32, "Job not found"),
                detail: Some(hstring!(32, ""))
            })
        );
        // Philon Proxy
        let resp = br#"{"error":[23,"Low difficulty share",null],"id":26,"result":false}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 23,
                message: hstring!(32, "Low difficulty share"),
                detail: None
            })
        );
        let resp = br#"{"error":[-32601,"Method not found",null],"id":1708966505,"result":false}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: -32601,
                message: hstring!(32, "Method not found"),
                detail: None
            })
        );
        // Braiins Pool
        let resp = br#"{"id":87,"result":null,"error":[30,"SInvalidJobId",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 30,
                message: hstring!(32, "SInvalidJobId"),
                detail: None
            })
        );
        let resp = br#"{"id":87,"result":null,"error":[33,"SInvalidVersion",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 33,
                message: hstring!(32, "SInvalidVersion"),
                detail: None
            })
        );
        let resp = br#"{"id":5,"result":null,"error":[34,"SInvalidTime",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 34,
                message: hstring!(32, "SInvalidTime"),
                detail: None
            })
        );
        let resp = br#"{"id":5,"result":null,"error":[35,"SInvalidExnSize",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 35,
                message: hstring!(32, "SInvalidExnSize"),
                detail: None
            })
        );
        let resp = br#"{"id":5,"result":null,"error":[38,"STooLowDiff",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 38,
                message: hstring!(32, "STooLowDiff"),
                detail: None
            })
        );
        let resp = br#"{"id":5,"result":null,"error":[39,"SStaleJobNoSub",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 39,
                message: hstring!(32, "SStaleJobNoSub"),
                detail: None
            })
        );
    }
}
