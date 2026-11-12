// Copyright 2024 Oxide Computer Company

//!
//! This file contains machinery for interacting with the illumos router socket.
//! This socket has the address family AF_ROUTE. Packets exchanged over an
//! AF_ROUTE socket have a special header described by `[sys::rt_msghdr]`.
//!
//! The structure of an AF_ROUTE message is the following.
//!
//! ```text
//! rt_msghdr: 74 bytes
//! route_addr_element_1: N bytes
//! route_addr_element_2: N bytes
//! ...
//! route_addr_element_N: N bytes
//! ```
//!
//! In the rt_msghdr there is a field `addrs` which is a bitmask that identifies
//! what address elements are present in the message. Members of this bitfield
//! are constants with the name format `RTA_<address name>`. These include
//!
//! ```text
//! RTA_DST =       1
//! RTA_GATEWAY =   (1<<1)
//! RTA_NETMASK =   (1<<2)
//! RTA_GENMASK =   (1<<3)
//! RTA_IFP =       (1<<4)
//! RTA_IFA =       (1<<5)
//! RTA_AUTHOR =    (1<<6)
//! RTA_BRD =       (1<<7)
//! RTA_SRC =       (1<<8)
//! RTA_DELAY =     (1<<9)
//! ```
//!
//! Address elements always appear in the order they are defined in the bitmask.
//! For example, a message containing RTA_DST RTA_GENMASK and RTA_AUTHOR will
//! always be structured as
//!
//! ```text
//! rt_msghdr
//! RTA_DST
//! RTA_GENMASK
//! RTA_AUTHOR
//! ```
//!

use crate::{
    sys::{
        self, addr_family_t, mib2_ipRouteEntry_t, mib2_ip_t,
        mib2_ipv6IfStatsEntry_t, mib2_ipv6RouteEntry_t, mib_req, opthdr,
        rt_msghdr, strbuf, Octet_t, T_error_ack, T_optmgmt_req, RTA_AUTHOR,
        RTA_BRD, RTA_DELAY, RTA_DST, RTA_GATEWAY, RTA_GENMASK, RTA_IFA,
        RTA_IFP, RTA_NETMASK, RTA_SRC,
    },
    AddressFamily, IpNet,
};
use std::mem::{size_of, MaybeUninit};
use std::os::raw::{c_char, c_int};
use std::os::unix::io::AsRawFd;
use std::ptr::{null, null_mut};
use std::slice::from_raw_parts;
use std::{
    io::{Read, Write},
    time::Duration,
};

use libc::{sockaddr, sockaddr_in, sockaddr_in6, AF_INET, AF_INET6, AF_ROUTE};

use socket2::{Domain, Socket, Type};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6,
};
use thiserror::Error;

// These items are missing from non-illumos platforms (such as Linux).
// We define them by hand below so that cargo-check/cargo-clippy are still
// functional when not run on an illumos machine.
#[cfg(target_os = "illumos")]
use libc::{sockaddr_dl, AF_LINK};

#[cfg(not(target_os = "illumos"))]
#[repr(C)]
struct sockaddr_dl {
    sdl_family: u16,
    sdl_index: u16,
    sdl_type: u8,
    sdl_nlen: u8,
    sdl_alen: u8,
    sdl_slen: u8,
    sdl_data: [i8; 244],
}

#[cfg(not(target_os = "illumos"))]
const AF_LINK: std::os::raw::c_int = 25;

#[derive(Error, Debug)]
pub enum Error {
    #[error("{0} not implemented")]
    NotImplemented(String),
    #[error("system error {0}")]
    SystemError(String),
    #[error("bad argument: {0}")]
    BadArgument(String),
    #[error("exists")]
    Exists,
    #[error("route does not exist")]
    DoesNotExist,
    #[error("insufficient resources")]
    InsufficientResources,
    #[error("insufficient permissions")]
    InsufficientPermissions,
    #[error("io error {0}")]
    IoError(#[from] std::io::Error),
}

#[derive(Debug)]
pub struct Route {
    pub dest: IpAddr,
    pub mask: u32,
    pub gw: IpAddr,
    pub ifx: Option<String>,
    pub src: Option<IpAddr>,
}

#[derive(Default, Debug)]
pub struct RtMsg {
    pub dst: Option<SocketAddr>,
    pub gw: Option<SocketAddr>,
    pub mask: Option<SocketAddr>,
    pub genmask: Option<SocketAddr>,
    pub ifp: Option<SocketDlAddr>,
    pub ifa: Option<SocketAddr>,
    pub author: Option<SocketAddr>,
    pub brd: Option<SocketAddr>,
    pub src: Option<SocketAddr>,
    pub delay: Option<u32>,
}

#[derive(Debug)]
pub struct SocketDlAddr {
    pub index: u16,
    pub name: String,
}

unsafe fn read_msg(buf: &[u8]) -> (RtMsg, &[u8]) {
    let hdr = buf.as_ptr() as *const rt_msghdr;
    let buf = &buf[std::mem::size_of::<rt_msghdr>()..];

    let (dst, buf) = get_addr_element(hdr, buf, RTA_DST as i32);
    let (gw, buf) = get_addr_element(hdr, buf, RTA_GATEWAY as i32);
    let (mask, buf) = get_addr_element(hdr, buf, RTA_NETMASK as i32);
    let (genmask, buf) = get_addr_element(hdr, buf, RTA_GENMASK as i32);
    let (ifp, buf) = get_dladdr_element(hdr, buf, RTA_IFP as i32);
    let (ifa, buf) = get_addr_element(hdr, buf, RTA_IFA as i32);
    let (author, buf) = get_addr_element(hdr, buf, RTA_AUTHOR as i32);
    let (brd, buf) = get_addr_element(hdr, buf, RTA_BRD as i32);
    let (src, buf) = get_addr_element(hdr, buf, RTA_SRC as i32);
    let (delay, buf) = get_u32_element(hdr, buf, RTA_DELAY as i32);

    (
        RtMsg {
            dst,
            gw,
            mask,
            genmask,
            ifp,
            ifa,
            author,
            brd,
            src,
            delay,
        },
        buf,
    )
}

unsafe fn get_u32_element(
    hdr: *const rt_msghdr,
    buf: &[u8],
    rta: i32,
) -> (Option<u32>, &[u8]) {
    if ((*hdr).addrs & rta) == 0 {
        return (None, buf);
    }
    let value = *(buf.as_ptr() as *const u32);
    (Some(value), &buf[4..])
}

unsafe fn get_dladdr_element(
    hdr: *const rt_msghdr,
    buf: &[u8],
    rta: i32,
) -> (Option<SocketDlAddr>, &[u8]) {
    if ((*hdr).addrs & rta) == 0 {
        return (None, buf);
    }
    let off = std::mem::size_of::<sockaddr_dl>();
    if buf.len() < off {
        return (None, buf);
    }

    let sa = &*(buf.as_ptr() as *mut sockaddr_dl);
    let index = sa.sdl_index;
    let mut name = String::new();
    let len = sa.sdl_nlen as usize;
    if len > 0 {
        let data: &[u8] =
            std::slice::from_raw_parts(sa.sdl_data.as_ptr() as *const u8, len);
        name = String::from_utf8_lossy(data).to_string();
    }

    (Some(SocketDlAddr { index, name }), &buf[off..])
}

unsafe fn get_addr_element(
    hdr: *const rt_msghdr,
    buf: &[u8],
    rta: i32,
) -> (Option<SocketAddr>, &[u8]) {
    if ((*hdr).addrs & rta) == 0 {
        return (None, buf);
    }

    let dst = buf.as_ptr() as *mut sockaddr;
    match (*dst).sa_family as i32 {
        libc::AF_INET => {
            let dst = dst as *const sockaddr_in;
            let off = std::mem::size_of::<sockaddr_in>();
            (
                Some(
                    SocketAddrV4::new(
                        Ipv4Addr::from((*dst).sin_addr.s_addr.to_be()),
                        (*dst).sin_port,
                    )
                    .into(),
                ),
                &buf[off..],
            )
        }
        libc::AF_INET6 => {
            let dst = dst as *const sockaddr_in6;
            let off = std::mem::size_of::<sockaddr_in6>();
            if buf.len() < off {
                return (None, buf);
            }
            (
                Some(
                    SocketAddrV6::new(
                        Ipv6Addr::from((*dst).sin6_addr.s6_addr),
                        (*dst).sin6_port,
                        (*dst).sin6_flowinfo,
                        (*dst).sin6_scope_id,
                    )
                    .into(),
                ),
                &buf[off..],
            )
        }
        _ => (None, buf),
    }
}

pub fn get_route(
    destination: IpNet,
    timeout: Option<Duration>,
) -> Result<Route, Error> {
    let mut sock = Socket::new(Domain::from(AF_ROUTE), Type::RAW, None)?;
    sock.set_read_timeout(timeout)?;
    let mut msglen = size_of::<rt_msghdr>();
    let flags = match destination {
        IpNet::V4(p) => {
            if p.is_host_net() {
                msglen += size_of::<sockaddr_in>();
                sys::RTF_HOST as i32
            } else {
                msglen += size_of::<sockaddr_in>() * 2;
                0i32
            }
        }
        IpNet::V6(p) => {
            if p.is_host_net() {
                msglen += size_of::<sockaddr_in6>();
                sys::RTF_HOST as i32
            } else {
                msglen += size_of::<sockaddr_in6>() * 2;
                0i32
            }
        }
    };

    let mut req = rt_msghdr {
        addrs: (RTA_DST | RTA_IFP) as i32,
        typ: sys::RTM_GET as u8,
        version: sys::RTM_VERSION as u8,
        pid: std::process::id() as i32,
        msglen: msglen as u16,
        flags,
        ..Default::default()
    };
    if flags == 0 {
        req.addrs |= RTA_NETMASK as i32;
    }

    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(unsafe {
        from_raw_parts(
            (&req as *const rt_msghdr) as *const u8,
            size_of::<rt_msghdr>(),
        )
    });
    serialize_addr(&mut buf, destination.addr());
    if flags == 0 {
        serialize_addr(&mut buf, destination.mask_addr());
    }

    let n = sock.write(&buf)?;
    if n < buf.len() {
        return Err(Error::SystemError(format!(
            "short write: {} < {}",
            n,
            buf.len()
        )));
    }

    let mut buf: [u8; 10240] = [0; 10240];
    let n = sock.read(&mut buf)?;
    let buf = &buf[..n];

    let (msg, _b) = unsafe { read_msg(buf) };

    let dest = msg
        .dst
        .ok_or(Error::SystemError("missing destination".into()))?;
    let mask = msg.mask.ok_or(Error::SystemError("missing mask".into()))?;
    let gw = msg.gw.ok_or(Error::SystemError("missing gateway".into()))?;
    let ifx = msg.ifp.map(|ifp| ifp.name);
    let src = msg.src.map(|sockaddr| sockaddr.ip());

    Ok(Route {
        dest: dest.ip(),
        mask: match mask {
            SocketAddr::V4(s) => u32::from(*s.ip()).leading_ones(),
            SocketAddr::V6(s) => u128::from(*s.ip()).leading_ones(),
        },
        gw: gw.ip(),
        ifx,
        src,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteFilter {
    pub exclude: c_int,
}

impl RouteFilter {
    pub const ALL: Self = Self { exclude: 0 };

    fn matches(&self, ire_type: c_int) -> bool {
        ire_type & self.exclude == 0
    }
}

impl Default for RouteFilter {
    fn default() -> Self {
        Self {
            exclude: sys::IRE_BROADCAST
                | sys::IRE_LOCAL
                | sys::IRE_IF_CLONE
                | sys::IRE_MULTICAST
                | sys::IRE_NOROUTE,
        }
    }
}

pub fn get_routes() -> Result<Vec<Route>, Error> {
    get_routes_filtered(RouteFilter::default())
}

pub fn get_routes_filtered(filter: RouteFilter) -> Result<Vec<Route>, Error> {
    // Opening /dev/arp gives us a STREAMS interface to IP. /dev/arp is used
    // instead of /dev/ip because it does not require `net_rawaccess`.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/arp")?;
    let fd = f.as_raw_fd();

    let req = mib_req {
        // For whatever reason, asking for MIB tables is carried by a TPI
        // options management request.
        req: T_optmgmt_req {
            PRIM_type: sys::T_SVR4_OPTMGMT_REQ,
            // Just need one options header
            OPT_length: size_of::<opthdr>() as i32,
            // Options header comes directly after the request
            OPT_offset: size_of::<T_optmgmt_req>() as i32,
            // Ask for the current "option" value
            MGMT_flags: sys::T_CURRENT,
        },
        opt: opthdr {
            // Signal that this is a MIB request.
            level: sys::MIB2_IP,
            name: 0,
            len: 0,
        },
    };
    // Package up the request in a streams buffer and send it.
    let ctl = strbuf {
        maxlen: 0,
        len: size_of::<mib_req>() as i32,
        buf: &req as *const mib_req as *mut c_char,
    };
    if unsafe { sys::putmsg(fd, &ctl, null(), 0) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    // Read the sequence of messages that comprise the response.
    let mut result = Vec::new();
    let mut v4_size = 0;
    let mut v6_size = 0;
    loop {
        // Read back the first part of a response. It should just be telling us
        // that there is "more data", how much "more" means, and what table
        // "more" contains. Or if there is nothing left to read the option
        // length on the ack will be zero.
        let mut ack = MaybeUninit::<mib_req>::zeroed();
        let mut ctl = strbuf {
            maxlen: size_of::<mib_req>() as i32,
            len: 0,
            buf: ack.as_mut_ptr() as *mut c_char,
        };
        let mut flags = 0;
        let rc = unsafe { sys::getmsg(fd, &mut ctl, null_mut(), &mut flags) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let ack = unsafe { ack.assume_init() };
        if (ctl.len as usize) >= size_of::<T_error_ack>()
            && ack.req.PRIM_type == sys::T_ERROR_ACK
        {
            let tea = unsafe {
                std::ptr::read(&ack as *const mib_req as *const T_error_ack)
            };
            let errno = if tea.TLI_error == sys::TSYSERR {
                tea.UNIX_error
            } else {
                libc::EPROTO
            };
            return Err(std::io::Error::from_raw_os_error(errno).into());
        }
        if (ctl.len as usize) < size_of::<mib_req>()
            || ack.req.PRIM_type != sys::T_OPTMGMT_ACK
            || ack.req.MGMT_flags != sys::T_SUCCESS
        {
            return Err(Error::SystemError("mib: unexpected reply".into()));
        }
        if rc == 0 && ack.opt.len == 0 {
            break;
        }
        if rc != sys::MOREDATA {
            return Err(Error::SystemError(format!("mib: getmsg {}", rc)));
        }

        // Now read that "more data"
        let mut data = vec![0u8; ack.opt.len as usize];
        let mut dbuf = strbuf {
            maxlen: data.len() as i32,
            len: 0,
            buf: data.as_mut_ptr() as *mut c_char,
        };
        let mut flags = 0;
        let rc = unsafe { sys::getmsg(fd, null_mut(), &mut dbuf, &mut flags) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if rc != 0 {
            return Err(Error::SystemError(format!("mib: getmsg data {}", rc)));
        }
        let len = match usize::try_from(dbuf.len) {
            Ok(len) if len <= data.len() => len,
            _ => {
                return Err(Error::SystemError(format!(
                    "mib: data length {}",
                    dbuf.len
                )))
            }
        };
        let data = &data[..len];

        // Elements of "more data" are either metadata about options (when
        // option name is zero) or the options themselves (when option name is
        // nonzero). Capture data from the two cases we care about, metadata
        // that gives us size info for routes and actual route data.
        match (ack.opt.level, ack.opt.name) {
            (sys::MIB2_IP, 0) => {
                v4_size =
                    unsafe { read_entry::<mib2_ip_t>(data) }?.ipRouteEntrySize
            }
            (sys::MIB2_IP6, 0) => {
                v6_size =
                    unsafe { read_entry::<mib2_ipv6IfStatsEntry_t>(data) }?
                        .ipv6RouteEntrySize
            }
            (sys::MIB2_IP, sys::MIB2_IP_ROUTE) => {
                for e in entries::<mib2_ipRouteEntry_t>(data, v4_size)?
                    .filter(|e| filter.matches(e.re_ire_type))
                {
                    let src_ip = Ipv4Addr::from(e.re_src_addr.to_ne_bytes());
                    let src = if src_ip.is_unspecified() {
                        None
                    } else {
                        Some(IpAddr::V4(src_ip))
                    };
                    result.push(Route {
                        dest: Ipv4Addr::from(e.ipRouteDest.to_ne_bytes())
                            .into(),
                        mask: e.ipRouteMask.count_ones(),
                        gw: Ipv4Addr::from(e.ipRouteNextHop.to_ne_bytes())
                            .into(),
                        ifx: octet_str(&e.ipRouteIfIndex),
                        src,
                    });
                }
            }
            (sys::MIB2_IP6, sys::MIB2_IP6_ROUTE) => {
                for e in entries::<mib2_ipv6RouteEntry_t>(data, v6_size)?
                    .filter(|e| filter.matches(e.re_ire_type))
                {
                    let src_ip = Ipv6Addr::from(e.re_src_addr);
                    let src = if src_ip.is_unspecified() {
                        None
                    } else {
                        Some(IpAddr::V6(src_ip))
                    };
                    result.push(Route {
                        dest: Ipv6Addr::from(e.ipv6RouteDest).into(),
                        mask: e.ipv6RoutePfxLength as u32,
                        gw: Ipv6Addr::from(e.ipv6RouteNextHop).into(),
                        ifx: octet_str(&e.ipv6RouteIfIndex),
                        src,
                    });
                }
            }
            _ => {}
        }
    }

    Ok(result)
}

// Kersplat some data onto a type.
unsafe fn read_entry<T: Copy>(data: &[u8]) -> Result<T, Error> {
    if data.len() < size_of::<T>() {
        return Err(Error::SystemError(format!(
            "mib: short entry {}",
            data.len()
        )));
    }
    Ok(std::ptr::read_unaligned(data.as_ptr() as *const T))
}

// Extract a set of entries from a blob of data given a chunk size.
fn entries<T: Copy>(
    data: &[u8],
    size: c_int,
) -> Result<impl Iterator<Item = T> + '_, Error> {
    let size = size as usize;
    if size < size_of::<T>() {
        return Err(Error::SystemError(format!("mib: entry size {}", size)));
    }
    Ok(data
        .chunks_exact(size)
        .map(|c| unsafe { std::ptr::read_unaligned(c.as_ptr() as *const T) }))
}

// Get a string from a puddle of octets.
fn octet_str(o: &Octet_t) -> Option<String> {
    let len = (o.o_length as usize).min(o.o_bytes.len());
    if len == 0 {
        return None;
    }
    let bytes: Vec<u8> = o.o_bytes[..len].iter().map(|&b| b as u8).collect();
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn add_route<A: AddressFamily>(
    destination: A::Net,
    gateway: A::Addr,
    interface: Option<String>,
    source: Option<A::Addr>,
) -> Result<(), Error> {
    mod_route::<A>(destination, gateway, interface, source, sys::RTM_ADD as u8)
}

pub fn ensure_route_present<A: AddressFamily>(
    destination: A::Net,
    gateway: A::Addr,
    interface: Option<String>,
    source: Option<A::Addr>,
) -> Result<(), Error> {
    // The routing socket has no upsert, so we have to make our own.
    // First, attempt to change the route. If it's missing, then try to add it.
    match mod_route::<A>(
        destination,
        gateway,
        interface.clone(),
        source,
        sys::RTM_CHANGE as u8,
    ) {
        Err(Error::DoesNotExist) => {}
        result => return result,
    }

    mod_route::<A>(destination, gateway, interface, source, sys::RTM_ADD as u8)
}

pub fn delete_route<A: AddressFamily>(
    destination: A::Net,
    gateway: A::Addr,
    interface: Option<String>,
) -> Result<(), Error> {
    mod_route::<A>(destination, gateway, interface, None, sys::RTM_DELETE as u8)
}

fn mod_route<A: AddressFamily>(
    destination: A::Net,
    gateway: A::Addr,
    interface: Option<String>,
    source: Option<A::Addr>,
    cmd: u8,
) -> Result<(), Error> {
    let destination: IpNet = destination.into();

    // normalize None into :: or 0.0.0.0
    let source = source.unwrap_or(A::UNSPECIFIED);

    // "no source" is encoded differently depending on the request type:
    //
    // RTM_ADD expects the full set of route attributes up front, so a missing
    // RTA_SRC indicates that there is no source to be set. Attempting to use
    // RTA_SRC with an empty/unspecified IP is rejected with EINVAL.
    //
    // RTM_CHANGE, on the other hand, expects this to be encoded in an RTA_SRC
    // carrying an empty/unspecified IP address (:: / 0.0.0.0). RTA_SRC is also
    // necessary for an RTM_CHANGE because it affects the change's semantics.
    // Without RTA_SRC, Illumos assumes an RTM_CHANGE is attempting to
    // overwite the route's nexthop to be the IP carried in RTA_GATEWAY. With
    // RTA_SRC, Illumos interprets RTA_GATEWAY as an additional selector used to
    // disambiguate between multiple routes to the same destination (e.g. ECMP).
    //
    // See: ip_rts_request_common() in inet/ip/ip_rts.c
    let encode_src = cmd == sys::RTM_CHANGE as u8 || source != A::UNSPECIFIED;

    let mut sock = Socket::new(Domain::from(AF_ROUTE), Type::RAW, None)?;

    // Every address in the message belongs to family A, so the message is the
    // header plus one sockaddr per address: destination, gateway, netmask, and
    // optionally the source.
    let mut msglen = size_of::<rt_msghdr>() + 3 * A::SOCKADDR_LEN;

    let mut flags = (sys::RTF_GATEWAY | sys::RTF_STATIC) as i32;
    let mut addrs = (RTA_DST | RTA_GATEWAY | RTA_NETMASK) as i32;
    if interface.is_some() {
        addrs |= sys::RTA_IFP as i32;
        msglen += size_of::<sockaddr_dl>();
    }
    if encode_src {
        flags |= sys::RTF_SETSRC as i32;
        addrs |= sys::RTA_SRC as i32;
        msglen += A::SOCKADDR_LEN;
    }

    let req = rt_msghdr {
        typ: cmd,
        msglen: msglen as u16,
        version: sys::RTM_VERSION as u8,
        addrs,
        pid: std::process::id() as i32,
        flags,
        ..Default::default()
    };

    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(unsafe {
        from_raw_parts(
            (&req as *const rt_msghdr) as *const u8,
            size_of::<rt_msghdr>(),
        )
    });

    serialize_addr(&mut buf, destination.addr());
    serialize_addr(&mut buf, gateway.into());
    serialize_addr(&mut buf, destination.mask_addr());

    if let Some(ifp) = interface {
        serialize_dladdr(&mut buf, &ifp, destination.addr())?;
    }

    if encode_src {
        serialize_addr(&mut buf, source.into());
    }

    let n = sock.write(&buf).map_err(|e| match e.raw_os_error() {
        Some(libc::EEXIST) => Error::Exists,
        Some(libc::ESRCH) => Error::DoesNotExist,
        _ => Error::IoError(e),
    })?;

    if n < buf.len() {
        return Err(Error::SystemError(format!(
            "short write: {} < {}",
            n,
            buf.len()
        )));
    }

    Ok(())
}

fn serialize_addr(buf: &mut Vec<u8>, a: IpAddr) {
    match a {
        IpAddr::V4(a) => {
            let sa = sockaddr_in {
                #[cfg(target_os = "macos")]
                sin_len: 0,
                sin_family: AF_INET as addr_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from(a).to_be(),
                },
                sin_zero: [0; 8],
            };
            buf.extend_from_slice(unsafe {
                from_raw_parts(
                    (&sa as *const sockaddr_in) as *const u8,
                    size_of::<sockaddr_in>(),
                )
            });
        }
        IpAddr::V6(a) => {
            let sa = unsafe {
                sockaddr_in6 {
                    sin6_family: AF_INET6 as addr_family_t,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: a.octets(),
                    },
                    sin6_scope_id: 0,
                    ..std::mem::zeroed()
                }
            };
            buf.extend_from_slice(unsafe {
                from_raw_parts(
                    (&sa as *const sockaddr_in6) as *const u8,
                    size_of::<sockaddr_in6>(),
                )
            });
        }
    };
}

fn serialize_dladdr(
    buf: &mut Vec<u8>,
    ifname: &str,
    ip: IpAddr,
) -> Result<(), Error> {
    let bs = ifname.as_bytes();
    if bs.len() > 244 {
        return Err(Error::BadArgument("ifname too long".into()));
    }

    let proto = match ip {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    } as u16;
    let ifnum = crate::ioctl::get_ifnum(ifname, proto)
        .map_err(|x| Error::SystemError(x.to_string()))?;
    let mut sa = unsafe {
        sockaddr_dl {
            sdl_family: AF_LINK as u16,
            sdl_index: ifnum as u16,
            sdl_nlen: bs.len() as u8,
            ..std::mem::zeroed()
        }
    };
    for (i, b) in bs.iter().enumerate() {
        sa.sdl_data[i] = *b as i8;
    }
    buf.extend_from_slice(unsafe {
        from_raw_parts(
            (&sa as *const sockaddr_dl) as *const u8,
            size_of::<sockaddr_dl>(),
        )
    });
    Ok(())
}
