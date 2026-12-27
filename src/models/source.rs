use laravel::db::Condition;

use crate::models::{MetricSample, Monitor, Problem, Server};

/// What has metrics, a history and problems: a server, or a monitor.
#[derive(Clone, Copy, Debug)]
pub enum Source<'a> {
    Server(&'a Server),
    Monitor(&'a Monitor),
}

impl Source<'_> {
    pub fn name(&self) -> &str {
        match self {
            Self::Server(server) => &server.name,
            Self::Monitor(monitor) => &monitor.name,
        }
    }

    pub fn server_id(&self) -> Option<i64> {
        match self {
            Self::Server(server) => Some(server.id),
            Self::Monitor(_) => None,
        }
    }

    pub fn monitor_id(&self) -> Option<i64> {
        match self {
            Self::Server(_) => None,
            Self::Monitor(monitor) => Some(monitor.id),
        }
    }

    /// `MetricSample::query().filter(source.has_sample())`
    pub fn has_sample(&self) -> Condition {
        match self {
            Self::Server(server) => MetricSample::server_id.eq(server.id),
            Self::Monitor(monitor) => MetricSample::monitor_id.eq(monitor.id),
        }
    }

    /// `Problem::query().filter(source.has_problem())`
    pub fn has_problem(&self) -> Condition {
        match self {
            Self::Server(server) => Problem::server_id.eq(server.id),
            Self::Monitor(monitor) => Problem::monitor_id.eq(monitor.id),
        }
    }
}

impl<'a> From<&'a Server> for Source<'a> {
    fn from(server: &'a Server) -> Self {
        Self::Server(server)
    }
}

impl<'a> From<&'a Monitor> for Source<'a> {
    fn from(monitor: &'a Monitor) -> Self {
        Self::Monitor(monitor)
    }
}
