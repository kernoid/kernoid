// SPDX-License-Identifier: MIT
#![doc = include_str!("../README.md")]

mod address;
mod client;
mod conn;
mod error;
mod message;
mod pool;
mod proxy;
mod response;
pub mod tls;
mod wire;

pub use address::{check_public_url, is_public};
pub use client::{Client, ClientBuilder, IntoUrl, RequestBuilder};
pub use conn::Body;
pub use error::{Error, Kind, Result};
pub use message::{Headers, Method, Status};
pub use response::Response;
pub use rustls;
pub use url::{self, Url};

#[cfg(test)]
mod tests;
