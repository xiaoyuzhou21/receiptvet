//! receiptvet — deterministic receipt/1 ledger for tools and agents, with a taint/1
//! provenance authorization layer in front of tool execution.
//!
//! Status derived from accounts, mandatory `uncovered[]`, machine-readable
//! `claims.allowed/forbidden`, content-addressed cache, hash-chained
//! per-call receipts. Zero dependencies, no unsafe, no network, no keys:
//! a receipt proves consistency and provenance, and says plainly what it
//! does not prove (see docs/receipt-1.md).

#![forbid(unsafe_code)]

pub mod cache;
pub mod i18n;
pub mod json;
pub mod mcp;
pub mod receipt;
pub mod run;
pub mod sha256;
pub mod taint;
pub mod tools;
pub mod view;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
