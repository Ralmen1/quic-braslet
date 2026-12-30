//! iOS physical-interface socket binding (`IP_BOUND_IF` / `IPV6_BOUND_IF`) to prevent
//! outbound TCP and UDP sockets inside `NEPacketTunnelProvider` from looping back into `utun`.

use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// Active physical outbound network interface index (`en0`, `pdp_ip0`, etc.) supplied by Swift
/// via `qb_ios_set_outbound_iface`. Value `0` means unbound (default OS routing).
pub static IOS_OUTBOUND_IFINDEX: AtomicU32 = AtomicU32::new(0);

#[cfg(target_os = "ios")]
const IP_BOUND_IF: libc::c_int = 25;
#[cfg(target_os = "ios")]
const IPV6_BOUND_IF: libc::c_int = 125;

pub fn set_outbound_iface(ifindex: u32) {
    IOS_OUTBOUND_IFINDEX.store(ifindex, Ordering::Release);
}

pub fn outbound_iface() -> u32 {
    IOS_OUTBOUND_IFINDEX.load(Ordering::Acquire)
}

#[cfg(target_os = "ios")]
pub fn bind_ios_outbound_socket(fd: std::os::fd::RawFd, is_v6: bool) -> io::Result<()> {
    let idx = IOS_OUTBOUND_IFINDEX.load(Ordering::Acquire);
    if idx == 0 {
        return Ok(());
    }
    let (level, optname) = if is_v6 {
        (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, IP_BOUND_IF)
    };
    let val: libc::c_uint = idx;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&val as *const libc::c_uint).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "ios"))]
pub fn bind_ios_outbound_socket(_fd: i32, _is_v6: bool) -> io::Result<()> {
    Ok(())
}

pub fn bind_ios_outbound_tcp(sock: &TcpSocket, is_v6: bool) -> io::Result<()> {
    #[cfg(target_os = "ios")]
    {
        use std::os::fd::AsRawFd;
        bind_ios_outbound_socket(sock.as_raw_fd(), is_v6)
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = (sock, is_v6);
        Ok(())
    }
}

pub fn bind_ios_outbound_socket2(sock: &Socket, is_v6: bool) -> io::Result<()> {
    #[cfg(target_os = "ios")]
    {
        use std::os::fd::AsRawFd;
        bind_ios_outbound_socket(sock.as_raw_fd(), is_v6)
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = (sock, is_v6);
        Ok(())
    }
}

/// Connect an outbound TCP stream bound to the active physical interface on iOS.
pub async fn connect_outbound_tcp(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let sock = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    bind_ios_outbound_tcp(&sock, addr.is_ipv6())?;
    let stream = tokio::time::timeout(timeout, sock.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp connect timed out"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Create an async non-blocking outbound UDP socket bound to the active physical interface on iOS.
pub fn create_outbound_udp(is_v6: bool) -> io::Result<UdpSocket> {
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    bind_ios_outbound_socket2(&sock, is_v6)?;
    let bind_addr: SocketAddr = if is_v6 {
        "[::]:0".parse().expect("valid ipv6 unspecified")
    } else {
        "0.0.0.0:0".parse().expect("valid ipv4 unspecified")
    };
    sock.bind(&bind_addr.into())?;
    sock.set_nonblocking(true)?;
    let std_udp: StdUdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_outbound_iface_atomic_roundtrip() {
        set_outbound_iface(0);
        assert_eq!(outbound_iface(), 0);
        set_outbound_iface(14);
        assert_eq!(outbound_iface(), 14);
        set_outbound_iface(0);
    }
}
