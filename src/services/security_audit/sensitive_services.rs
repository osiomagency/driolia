//! The services that must not be reachable from the Internet, by the port they usually listen on.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Danger {
    /// Often without a password, and emptied within hours once found.
    Data,
    /// Gives control of the server or of what runs on it.
    Control,
    /// Everything goes through in clear, passwords included.
    Clear,
    /// Made for a local network.
    LocalNetwork,
}

pub struct SensitivePort {
    pub port: i64,
    pub name: &'static str,
    pub danger: Danger,
}

const fn sensitive(port: i64, name: &'static str, danger: Danger) -> SensitivePort {
    SensitivePort { port, name, danger }
}

const PORTS: [SensitivePort; 25] = [
    sensitive(21, "FTP", Danger::Clear),
    sensitive(23, "Telnet", Danger::Clear),
    sensitive(111, "rpcbind", Danger::LocalNetwork),
    sensitive(139, "Samba", Danger::LocalNetwork),
    sensitive(445, "Samba", Danger::LocalNetwork),
    sensitive(873, "rsync", Danger::LocalNetwork),
    sensitive(1433, "SQL Server", Danger::Data),
    sensitive(1521, "Oracle", Danger::Data),
    sensitive(2049, "NFS", Danger::LocalNetwork),
    sensitive(2375, "L'API de Docker", Danger::Control),
    sensitive(2379, "etcd", Danger::Data),
    sensitive(3306, "MySQL ou MariaDB", Danger::Data),
    sensitive(5432, "PostgreSQL", Danger::Data),
    sensitive(5601, "Kibana", Danger::Control),
    sensitive(5672, "RabbitMQ", Danger::Data),
    sensitive(5900, "VNC", Danger::Control),
    sensitive(5984, "CouchDB", Danger::Data),
    sensitive(6379, "Redis", Danger::Data),
    sensitive(8086, "InfluxDB", Danger::Data),
    sensitive(9042, "Cassandra", Danger::Data),
    sensitive(9200, "Elasticsearch", Danger::Data),
    sensitive(9300, "Elasticsearch, entre nœuds", Danger::Data),
    sensitive(11211, "Memcached", Danger::Data),
    sensitive(15672, "L'administration de RabbitMQ", Danger::Control),
    sensitive(27017, "MongoDB", Danger::Data),
];

pub fn find(port: i64) -> Option<&'static SensitivePort> {
    PORTS.iter().find(|sensitive| sensitive.port == port)
}
