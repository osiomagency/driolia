use laravel::model::{BelongsTo, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::Server;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum AgentJobState {
    Waiting,
    Running,
    Done,
}

/// A command on its way to the agent of a server. The process that wants it run and the one that
/// talks to the agent may differ: they only meet here. Deleted as soon as its result is read.
#[model]
pub struct AgentJob {
    pub id: i64,
    pub server_id: i64,
    #[serde(skip)]
    pub command: String,
    /// Started by a person or a schedule, as opposed to what the panel reads by itself.
    pub is_long: bool,
    pub timeout_seconds: i64,
    #[default]
    pub state: AgentJobState,
    pub exit_code: Option<i64>,
    #[default]
    pub timed_out: bool,
    /// When it is too late for the agent to take it or, once taken, to finish it.
    pub expires_at: Timestamp,
    /// The last time the agent said something about it.
    pub reported_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server: BelongsTo<Server>,
}

/// A piece of what the command printed.
#[model]
pub struct AgentJobOutput {
    pub id: i64,
    pub agent_job_id: i64,
    pub position: i64,
    #[serde(skip)]
    pub content: Vec<u8>,
}
