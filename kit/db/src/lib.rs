// SPDX-License-Identifier: MIT
#![doc = include_str!("../README.md")]

use std::future::Future;
use std::pin::Pin;

mod db;
mod error;
mod migrate;
pub mod model;
pub mod op;
#[cfg(any(feature = "memory", feature = "sqlite"))]
mod signal;
#[cfg(any(feature = "postgres", feature = "sqlite", feature = "device"))]
// The device's adapter takes tables apart nowhere: the servers' do.
#[cfg_attr(not(any(feature = "postgres", feature = "sqlite")), allow(dead_code))]
mod sql;
#[cfg(feature = "start")]
mod start;
mod value;

#[cfg(feature = "conformance")]
pub mod conformance;
#[cfg(feature = "device")]
pub mod device;
#[cfg(feature = "memory")]
pub mod memory;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;

pub use db::{Adapter, Capabilities, Clock, Db, Isolation, Listen, Listener, Manual, Transaction, Tries, Tx};
pub use error::{Error, Result, Retry};
pub use migrate::Migrated;
pub use model::{Collection, Collections, Field, Index, Only, Part, Step};
pub use op::{Changes, Cond, Find, FromValue, Lock, Object, One, Op, Operand, Reply, Row};
#[cfg(feature = "start")]
pub use start::{sqlite_started, start_sqlite};
pub use value::{Kind, Value, to_micros};

/// A future an adapter gives back.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
