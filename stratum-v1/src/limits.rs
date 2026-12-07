// SPDX-FileCopyrightText: © 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Limits on peer-supplied values that are used to slice or resize a buffer.
//!
//! Everything else the pool sends is bounded by the field types in the
//! `heapless` build, and only by the frame (at most `RX_BUF_SIZE`) with `alloc`.
//!
//! The `heapless` capacities a pool is most likely to exceed are named here:
//! [`JOB_ID_MAX`], [`COINB1_MAX`] and [`COINB2_MAX`]. A `mining.notify` over
//! one of them is rejected with [`Error::FieldTooLarge`]. They do not apply
//! with `alloc`, which is the remedy for a pool that exceeds them.

use crate::{Error, Field, Result};

/// Exact length of the hex-encoded previous block hash, in characters.
///
/// [`Work::prev_hash`] is decoded by slicing the field at fixed offsets, so
/// anything but 32 hex-encoded bytes is rejected.
///
/// [`Work::prev_hash`]: crate::Work::prev_hash
pub const PREV_HASH_HEX_LEN: usize = 64;

/// Maximum extranonce2 size accepted from the pool, in bytes.
///
/// The pool picks this value and it sizes the extranonce2 buffer the client
/// rolls, so it is bounded before it reaches any resize.
pub const EXTRANONCE2_SIZE_MAX: usize = 8;

/// Capacity of [`Work::job_id`] in the `heapless` build, in bytes.
///
/// [`Work::job_id`]: crate::Work::job_id
pub const JOB_ID_MAX: usize = 32;

/// Capacity of [`Work::coinb1`] in the `heapless` build, in decoded bytes.
///
/// [`Work::coinb1`]: crate::Work::coinb1
pub const COINB1_MAX: usize = 128;

/// Capacity of [`Work::coinb2`] in the `heapless` build, in decoded bytes.
///
/// The coinbase outputs are in this part, so it grows with every address the
/// pool pays in the block.
///
/// [`Work::coinb2`]: crate::Work::coinb2
pub const COINB2_MAX: usize = 130;

/// Reject `actual` unless it is exactly `expected`.
pub(crate) fn check_exact(field: Field, actual: usize, expected: usize) -> Result<()> {
    if actual != expected {
        return Err(Error::InvalidFieldLength {
            field,
            expected,
            actual,
        });
    }
    Ok(())
}

/// Reject `actual` if it is over `max`.
pub(crate) fn check_max(field: Field, actual: usize, max: usize) -> Result<()> {
    if actual > max {
        return Err(Error::FieldTooLarge { field, max, actual });
    }
    Ok(())
}
