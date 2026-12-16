//! Fleet-wide live hunting (secops-hunt): ask every endpoint one question at
//! once. A run queues a `hunt` command per target agent on the fleet's
//! command channel; results come back through the command result (or the
//! uploaded result file), are stored per agent with row counts, errors and
//! timing, and are served as one grid with an agent column. Saved hunts,
//! the built-in pack, schedules with diff alerts and agent tags live here
//! too. Tables are prefixed `hunt_`.

mod api;
pub mod engine;
pub mod store;

pub use api::routes;
pub use engine::tick;
