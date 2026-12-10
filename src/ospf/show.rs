//! Snapshots for `show ospf neighbors|interface|lsadb|state`, published by each
//! running OSPF instance and read by the CLI (same pattern as `show bfd sessions`).

use super::iface::{IfState, IfType};
use super::io::{Engine, Iface};
use super::lsdb::Lsdb;
use super::nbr::NState;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Instant;

#[derive(Clone, Default)]
pub struct Snap {
    pub neighbors: Vec<String>,
    pub interfaces: Vec<String>,
    pub lsadb: Vec<String>,
}

static SNAPS: Mutex<BTreeMap<String, Snap>> = Mutex::new(BTreeMap::new());

pub fn get(name: &str) -> Option<Snap> {
    SNAPS.lock().unwrap().get(name).cloned()
}

pub fn names() -> Vec<String> {
    SNAPS.lock().unwrap().keys().cloned().collect()
}

pub fn remove(name: &str) {
    SNAPS.lock().unwrap().remove(name);
}

fn q(x: u32) -> Ipv4Addr {
    Ipv4Addr::from(x)
}

/// Router ID of the router with interface address `a` on `i` (us or a neighbor).
fn rid_of(e: &Engine, i: &Iface, a: Ipv4Addr) -> Ipv4Addr {
    if a == i.addr {
        return q(e.rid);
    }
    i.nbrs.values().find(|n| n.addr == a).map(|n| q(n.rid)).unwrap_or(Ipv4Addr::UNSPECIFIED)
}

fn type_name(t: IfType) -> &'static str {
    match t {
        IfType::Broadcast => "broadcast",
        IfType::PtP => "ptp",
        IfType::PtMp => "ptmp",
    }
}

fn lsadb(out: &mut Vec<String>, title: String, db: &Lsdb, now: Instant) {
    out.push(String::new());
    out.push(title);
    out.push(String::new());
    out.push(" Type   LS ID           Router          Sequence   Age  Checksum".into());
    for (k, e) in &db.lsas {
        let h = &e.lsa.hdr;
        out.push(format!(" {:04x}  {:<15} {:<15}  {:08x} {:5}    {:04x}", k.typ, q(k.id), q(k.adv), h.seq, e.age(now), h.checksum));
    }
}

impl Engine {
    pub fn publish(&self, name: &str) {
        let now = Instant::now();
        let mut ifs: Vec<&Iface> = self.ifs.values().collect();
        ifs.sort_by(|a, b| a.name.cmp(&b.name));
        let mut s = Snap::default();
        for i in &ifs {
            for n in i.nbrs.values() {
                let pos = if i.typ == IfType::PtP {
                    "PtP"
                } else if n.addr == i.dr {
                    "DR"
                } else if n.addr == i.bdr {
                    "BDR"
                } else {
                    "Other"
                };
                let st = if n.state >= NState::TwoWay { format!("{}/{pos}", n.state.name()) } else { n.state.name().to_string() };
                let dt = n.dead_at.saturating_duration_since(now).as_secs_f64();
                s.neighbors.push(format!("{:<12}\t{:3}\t{:<15}\t{:5.3}\t{:<10} {:<12}", q(n.rid), n.prio, st, dt, i.name, n.addr));
            }
            let c = &i.conf;
            let o = &mut s.interfaces;
            o.push(format!("Interface {} ({}/{})", i.name, i.addr, i.len));
            o.push(format!("\tType: {}{}", type_name(i.typ), if c.stub { " (stub)" } else { "" }));
            o.push(format!("\tArea: {} ({})", q(i.area), i.area));
            o.push(format!("\tState: {}", if i.state == IfState::Down { "Down" } else { i.state.name() }));
            o.push(format!("\tPriority: {}", c.priority));
            o.push(format!("\tCost: {}", c.cost));
            o.push(format!("\tHello timer: {}", c.hello));
            o.push(format!("\tWait timer: {}", c.wait_time()));
            o.push(format!("\tDead timer: {}", c.dead_interval()));
            o.push(format!("\tRetransmit timer: {}", c.retransmit));
            if i.typ == IfType::Broadcast {
                o.push(format!("\tDesignated router (ID): {}", rid_of(self, i, i.dr)));
                o.push(format!("\tDesignated router (IP): {}", i.dr));
                o.push(format!("\tBackup designated router (ID): {}", rid_of(self, i, i.bdr)));
                o.push(format!("\tBackup designated router (IP): {}", i.bdr));
            }
            let full = i.nbrs.values().filter(|n| n.state == NState::Full).count();
            o.push(format!("\tNeighbors: {} ({} full)", i.nbrs.len(), full));
        }
        lsadb(&mut s.lsadb, "Global".into(), &self.ext, now);
        for (id, a) in &self.areas {
            lsadb(&mut s.lsadb, format!("Area {}", q(*id)), &a.db, now);
        }
        SNAPS.lock().unwrap().insert(name.to_string(), s);
    }
}
