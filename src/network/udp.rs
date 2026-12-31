//! UDP sockets for asking a whole network something.

use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::net::UdpSocket;

/// A socket on a free port. `ttl` limits how many routers a multicast crosses.
pub fn open(iface_ip: Ipv4Addr, ttl: u32) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    into_tokio(socket, (iface_ip, 0), iface_ip, ttl)
}

/// A socket that receives what is sent to a multicast group. It shares the
/// port with other programs that listen there, such as Avahi.
pub fn join(iface_ip: Ipv4Addr, group: Ipv4Addr, port: u16, ttl: u32) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(target_vendor = "apple")]
    socket.set_reuse_port(true)?;
    socket.join_multicast_v4(&group, &iface_ip)?;
    into_tokio(socket, (Ipv4Addr::UNSPECIFIED, port), iface_ip, ttl)
}

fn into_tokio(
    socket: Socket,
    address: (Ipv4Addr, u16),
    iface_ip: Ipv4Addr,
    ttl: u32,
) -> io::Result<UdpSocket> {
    socket.bind(&SocketAddr::from(address).into())?;
    socket.set_multicast_if_v4(&iface_ip)?;
    socket.set_multicast_ttl_v4(ttl)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// Wait for a packet on a socket that may not be there.
pub async fn receive(
    socket: Option<&UdpSocket>,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}
