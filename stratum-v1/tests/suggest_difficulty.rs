// SPDX-FileCopyrightText: © 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers to `mining.suggest_difficulty` sent as a request.
//!
//! Pools answer it in different ways, or not at all, and only
//! `mining.set_difficulty` may change the difficulty.

#![cfg(feature = "suggest-difficulty-request")]

mod common;

use common::{stream, MockPool};
use stratum_v1::{Client, Error, Extensions, Message};

const TX: usize = 512;
const RX: usize = 1024;

/// The configure request takes id 1, so the first suggestion takes id 2.
const CONFIGURED: &[u8] = br#"{"error":null,"id":1,"result":{}}"#;

/// Poll until the client reports a message or an error.
async fn next(client: &mut Client<MockPool, RX, TX>) -> Result<Message, Error> {
    for _ in 0..8 {
        if let Some(msg) = client.poll_message().await? {
            return Ok(msg);
        }
    }
    panic!("no message after 8 polls");
}

/// A client that has been configured, ready to suggest a difficulty, with
/// `lines` to read after the configure response.
async fn configured(lines: &[&[u8]]) -> Client<MockPool, RX, TX> {
    let mut all = vec![CONFIGURED];
    all.extend_from_slice(lines);
    let mut client = Client::new(MockPool::new(&stream(&all)));
    client
        .send_configure(Extensions {
            version_rolling: None,
            minimum_difficulty: None,
            subscribe_extranonce: None,
            info: None,
        })
        .await
        .unwrap();
    assert_eq!(next(&mut client).await, Ok(Message::Configured));
    client
}

/// pogolo accepts the suggestion, then sets the difficulty.
#[tokio::test]
async fn an_accepted_suggestion_does_not_set_the_difficulty() {
    let mut client = configured(&[
        br#"{"id":2,"result":true,"error":null}"#,
        br#"{"id":null,"method":"mining.set_difficulty","params":[512]}"#,
    ])
    .await;
    client.send_suggest_difficulty(512).await.unwrap();

    assert_eq!(
        next(&mut client).await,
        Ok(Message::DifficultySuggestion {
            difficulty: 512,
            result: Ok(true),
        })
    );
    assert_eq!(next(&mut client).await, Ok(Message::Difficulty(512.0)));
}

/// pogolo declines a suggestion it ignores or finds too low, and keeps its own
/// difficulty. Taking the suggested one would get every share rejected.
#[tokio::test]
async fn a_declined_suggestion_is_reported_with_the_pool_reason() {
    let mut client = configured(&[
        br#"{"id":2,"result":null,"error":[406,"Not accepted",null]}"#,
        br#"{"id":null,"method":"mining.set_difficulty","params":[1000]}"#,
    ])
    .await;
    client.send_suggest_difficulty(512).await.unwrap();

    assert_eq!(
        next(&mut client).await,
        Ok(Message::DifficultySuggestion {
            difficulty: 512,
            result: Err(Error::Pool {
                code: 406,
                message: "Not accepted".try_into().unwrap(),
                detail: None,
            }),
        })
    );
    assert_eq!(next(&mut client).await, Ok(Message::Difficulty(1000.0)));
}

/// An answer in an unexpected shape is still attributed to the suggestion, and
/// counts as a refusal.
#[tokio::test]
async fn an_unparsable_answer_is_reported_as_a_refusal() {
    let mut client = configured(&[
        br#"{"id":2,"result":null,"error":{"code":406,"message":"Not accepted"}}"#,
        br#"{"id":3,"result":false,"error":null}"#,
    ])
    .await;
    client.send_suggest_difficulty(512).await.unwrap();

    let msg = next(&mut client).await.unwrap();
    assert!(
        matches!(
            msg,
            Message::DifficultySuggestion {
                difficulty: 512,
                result: Err(Error::JsonError(_)),
            }
        ),
        "{msg:?}"
    );

    client.send_suggest_difficulty(256).await.unwrap();
    assert_eq!(
        next(&mut client).await,
        Ok(Message::DifficultySuggestion {
            difficulty: 256,
            result: Ok(false),
        })
    );
}

/// public-pool never answers the request and sets the difficulty instead.
/// Suggestions that are never answered must not hold request slots: the
/// heapless build has 16.
#[tokio::test]
async fn unanswered_suggestions_cost_nothing() {
    let mut client = configured(&[
        br#"{"id":null,"method":"mining.set_difficulty","params":[512]}"#,
        br#"{"id":42,"error":null,"result":[[["mining.notify","e26e1928"]],"e26e1928",4]}"#,
    ])
    .await;
    for _ in 0..40 {
        client.send_suggest_difficulty(512).await.unwrap();
    }
    assert_eq!(next(&mut client).await, Ok(Message::Difficulty(512.0)));

    // The request map still takes a request, and its answer is matched.
    client.send_connect(None).await.unwrap();
    assert_eq!(next(&mut client).await, Ok(Message::Connected));
}

/// A new suggestion replaces the one still waiting: a late answer to the old
/// one is an unknown id, and the answer to the new one is reported.
#[tokio::test]
async fn a_new_suggestion_replaces_the_waiting_one() {
    let mut client = configured(&[
        br#"{"id":2,"result":true,"error":null}"#,
        br#"{"id":3,"result":true,"error":null}"#,
    ])
    .await;
    client.send_suggest_difficulty(512).await.unwrap();
    client.send_suggest_difficulty(1024).await.unwrap();

    assert_eq!(next(&mut client).await, Err(Error::IdNotFound(2)));
    assert_eq!(
        next(&mut client).await,
        Ok(Message::DifficultySuggestion {
            difficulty: 1024,
            result: Ok(true),
        })
    );
}
