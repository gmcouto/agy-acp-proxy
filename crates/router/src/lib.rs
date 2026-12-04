//! Model-to-quota-group classifier, union catalog aggregator, and account selector.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod catalog;
pub mod group;
pub mod selector;

pub use agy_proxy_core as core;
pub use catalog::build_union_catalog;
pub use group::classify_model_group;
pub use selector::{
    DefaultAccountRouter, RouterSnapshot, SelectionParams, select_account_from_snapshot,
};
