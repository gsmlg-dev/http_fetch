defmodule AbyssDhcpSocket.Native do
  @moduledoc """
  Production DHCP socket implementation via Rust NIF.

  Loads the `dhcp_socket` Rust crate compiled by Rustler. Provides a
  broadcast-capable UDP socket bound to the interface (`SO_BINDTODEVICE` on
  Linux, `IP_BOUND_IF` on macOS; unsupported on FreeBSD) and raw ARP socket support for Duplicate
  Address Detection (RFC 5227).

  ## Owner messages

  A background poll thread delivers messages to the `owner` pid passed to
  `open/2`. The socket starts with one receive credit. After consuming a packet
  message, call `active_once/1` to allow one more DHCP or ARP packet. Repeated
  calls while already armed do not accumulate credit, and excess traffic stays
  in bounded kernel buffers or is dropped.

  Every message carries the socket (the term `open/2` returned) as its second
  element, so an owner holding several sockets can tell them apart:

  - `{:dhcp_rx, socket, binary}` - received DHCP packet (raw UDP payload)
  - `{:arp_rx, socket, binary}` - received ARP frame (full Ethernet frame)
  - `{:dhcp_socket_down, socket, :poll_error | :recv_error | :socket_error}` - the
    poll thread exited abnormally; the socket no longer receives packets and
    the owner should `close/1` it and open a new one
  - `{:arp_socket_down, socket, :recv_error | :socket_error}` - the ARP socket
    failed; DAD probes are unavailable but DHCP reception continues

  No message is sent when the thread exits due to `close/1` or because the
  owner process died. The poll thread keeps the socket alive, so it is released
  by `close/1` or when the owner exits (detected within about a second); it is
  not released merely because the caller dropped its reference.
  """

  use Rustler,
    otp_app: :abyss_raw,
    crate: "dhcp_socket",
    path: "native/dhcp_socket"

  @spec open(String.t(), pid()) :: reference() | {:error, term()}
  def open(_interface, _owner), do: :erlang.nif_error(:nif_not_loaded)

  @spec send_broadcast(reference(), binary()) :: :ok | {:error, term()}
  def send_broadcast(_socket, _packet), do: :erlang.nif_error(:nif_not_loaded)

  @spec send_unicast(reference(), :inet.ip4_address(), binary()) :: :ok | {:error, term()}
  def send_unicast(_socket, _dest_ip, _packet), do: :erlang.nif_error(:nif_not_loaded)

  @spec send_arp_probe(reference(), :inet.ip4_address()) :: :ok | {:error, term()}
  def send_arp_probe(_socket, _target_ip), do: :erlang.nif_error(:nif_not_loaded)

  @doc "Grant one receive credit after consuming a DHCP or ARP packet message."
  @spec active_once(reference()) :: :ok | {:error, term()}
  def active_once(_socket), do: :erlang.nif_error(:nif_not_loaded)

  @spec close(reference()) :: :ok
  def close(_socket), do: :erlang.nif_error(:nif_not_loaded)
end
