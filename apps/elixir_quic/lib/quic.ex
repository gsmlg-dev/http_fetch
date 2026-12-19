defmodule Quic do
  @moduledoc """
  Certificate-based QUIC v1 reliable streams with bounded pull consumption.

  See `docs/quic/consumer-contract.md` for ownership, generation handles, deadlines,
  admission outcomes and limitations. ALPN is metadata; application protocols
  are provided by consumers.

  Endpoints created with `listen/1` or `client/1` accept `idle_timeout` as
  positive milliseconds (default `30_000`) or `:infinity`. The latter advertises
  a disabled local idle limit; both endpoints must disable their limits to avoid
  a finite idle timer. A peer's finite limit still applies. Handshake, operation,
  closing and draining deadlines remain finite. `info/1` and ready metadata expose
  `idle_timeout` with `local_ms`, `peer_ms`, `negotiated_ms`, and `effective_ms`
  (milliseconds or `:infinity`); the effective period includes a three-PTO floor.
  Callers can use `ping/2` at a finite cadence below the peer limit. Admission is
  not a peer ACK, and repeated sends without processing peer packets cannot
  postpone local idle expiry indefinitely. No automatic keepalive task is created.

  Server endpoints use source-address-validating QUIC Retry by default before
  allocating connection state. `retry: false` is an explicit opt-out for
  deployments with equivalent upstream address validation and must not be used
  on an untrusted network. Pending server handshakes are also limited per source
  address and per IPv4 /24 or IPv6 /64 prefix, while ready connections no longer
  consume those pending quotas.
  """
  alias Quic.{Connection, Endpoint}
  alias Quic.Runtime.{ConnectionHandle, StreamHandle}

  @type failure :: {:error, term()} | {:blocked, term()} | {:unknown, reference()}
  @type operation_options :: keyword()

  @spec local(pid()) :: {:inet.ip_address(), :inet.port_number()} | {:error, term()}
  def local(endpoint), do: Endpoint.local(endpoint)
  @spec listen(keyword()) :: GenServer.on_start()
  def listen(opts), do: Endpoint.start_link(public_opts(opts, :server))
  @spec client(keyword()) :: GenServer.on_start()
  def client(opts) do
    opts = public_opts(opts, :client)

    case Keyword.get(opts, :cleanup) do
      nil -> Endpoint.start_link(opts)
      %Quic.Cleanup.Lease{} = lease -> tracked_client(opts, lease)
      _ -> {:error, :invalid_cleanup_lease}
    end
  end

  defp tracked_client(opts, lease) do
    deadline = Quic.Cleanup.deadline(opts)
    opts = Keyword.put(opts, :deadline, deadline)

    with {:ok, birth} <- Quic.Cleanup.reserve(lease, :endpoint, deadline) do
      case Endpoint.start_link(Keyword.put(opts, :cleanup_birth, birth)) do
        {:ok, _} = result ->
          result

        {:error, _} = error ->
          # Only an unconsumed permit can establish that start failed pre-effect.
          Quic.Cleanup.no_birth(birth)
          error
      end
    end
  end

  defp public_opts(opts, role) do
    opts
    |> Keyword.put(:role, role)
    |> Keyword.put(:public, true)
    |> Keyword.put_new(:acceptor, self())
    |> Keyword.update(:streams, [delivery: :manual], &Keyword.put(&1, :delivery, :manual))
  end

  @spec connect(pid(), {:inet.ip_address(), :inet.port_number()}, operation_options()) ::
          {:ok, ConnectionHandle.t()} | failure()
  def connect(endpoint, remote, opts \\ []), do: Endpoint.connect(endpoint, remote, opts)

  @spec accept(pid(), non_neg_integer() | operation_options()) ::
          {:ok, ConnectionHandle.t()} | failure()
  def accept(endpoint, timeout_or_opts \\ 5_000), do: Endpoint.accept(endpoint, timeout_or_opts)

  @spec attach(ConnectionHandle.t(), pid(), keyword()) :: :ok | failure()
  def attach(%ConnectionHandle{id: pid, generation: generation}, consumer, opts \\ []),
    do: Connection.attach(pid, generation, consumer, opts)

  @spec ready(ConnectionHandle.t()) :: :ready | :pending | failure()
  def ready(%ConnectionHandle{id: pid, generation: generation}),
    do: Connection.ready(pid, generation)

  @doc """
  Open a locally initiated stream.

  `reliable_prefix: bytes` declares the first `bytes` of the send direction as
  a reliable prefix. When both endpoints negotiated reliable reset
  (`reset_stream_at`), a peer STOP_SENDING is answered with RESET_STREAM_AT
  carrying the STOP_SENDING code and a reliable size equal to the admitted part
  of that prefix. Without negotiation, or with a zero prefix, the answer is an
  ordinary RESET_STREAM.
  """
  @spec open_stream(ConnectionHandle.t(), :bidi | :uni, operation_options()) ::
          {:ok, StreamHandle.t()} | failure()
  def open_stream(%ConnectionHandle{id: pid, generation: generation}, kind, opts \\ []),
    do: Connection.open_public_stream(pid, generation, kind, opts)

  @spec send_stream(StreamHandle.t(), binary(), boolean(), operation_options()) ::
          {:ok, reference()} | failure()
  def send_stream(
        %StreamHandle{
          connection: %ConnectionHandle{id: pid, generation: generation},
          id: id,
          epoch: epoch
        },
        data,
        fin \\ false,
        opts \\ []
      ),
      do:
        Connection.send_public_stream(
          pid,
          generation,
          id,
          data,
          fin,
          Keyword.put(opts, :stream_epoch, epoch)
        )

  @spec read(StreamHandle.t(), pos_integer(), operation_options()) :: {:ok, list()} | failure()
  def read(
        %StreamHandle{
          connection: %ConnectionHandle{id: pid, generation: generation},
          id: id,
          epoch: epoch
        },
        max,
        opts \\ []
      ),
      do: Connection.read(pid, generation, id, max, Keyword.put(opts, :stream_epoch, epoch))

  @doc """
  Admit one QUIC PING for caller-managed keepalive.

  Uses the same finite operation deadlines, deduplication, bounded send queue and
  recovery as stream sends. `{:ok, ref}` reports admission, not peer receipt or ACK.
  Choose a finite cadence below the peer's advertised idle limit, available in
  `info/1`. Sending without successfully processing peer packets cannot postpone
  local idle expiry indefinitely. No periodic task or timer is created.
  """
  @spec ping(ConnectionHandle.t(), operation_options()) :: {:ok, reference()} | failure()
  def ping(%ConnectionHandle{id: pid, generation: generation}, opts \\ []),
    do: Connection.ping(pid, generation, opts)

  @spec send_datagram(ConnectionHandle.t(), binary(), operation_options()) ::
          {:ok, reference()} | failure()
  def send_datagram(%ConnectionHandle{id: pid, generation: generation}, data, opts \\ []),
    do: Connection.send_public_datagram(pid, generation, data, opts)

  @spec read_datagrams(ConnectionHandle.t(), pos_integer(), operation_options()) ::
          {:ok, [binary()]} | failure()
  def read_datagrams(%ConnectionHandle{id: pid, generation: generation}, max \\ 32, opts \\ []),
    do: Connection.read_datagrams(pid, generation, max, opts)

  @spec events(ConnectionHandle.t(), pos_integer(), operation_options()) ::
          {:ok, list()} | failure()
  def events(%ConnectionHandle{id: pid, generation: generation}, max \\ 32, opts \\ []),
    do: Connection.events(pid, generation, max, opts)

  @spec info(ConnectionHandle.t()) :: {:ok, map()} | failure()
  def info(%ConnectionHandle{id: pid, generation: generation}),
    do: Connection.info(pid, generation)

  @doc "Admit explicit migration of an exclusive standalone client; reconcile the retained ref."
  @spec migrate(ConnectionHandle.t(), operation_options()) :: {:ok, reference()} | failure()
  def migrate(%ConnectionHandle{id: pid, generation: generation}, opts),
    do: Connection.migrate(pid, generation, opts)

  @spec operation_status(ConnectionHandle.t() | pid(), reference()) ::
          map() | :unknown | failure()
  def operation_status(%ConnectionHandle{id: pid, generation: generation}, ref),
    do: Connection.operation_status(pid, generation, ref)

  def operation_status(endpoint, ref) when is_pid(endpoint),
    do: Endpoint.operation_status(endpoint, ref)

  @spec reset_stream(StreamHandle.t(), non_neg_integer(), operation_options()) ::
          {:ok, reference()} | failure()
  def reset_stream(
        %StreamHandle{
          connection: %ConnectionHandle{id: pid, generation: generation},
          id: id,
          epoch: epoch
        },
        code,
        opts \\ []
      ),
      do:
        Connection.reset_public_stream(
          pid,
          generation,
          id,
          code,
          Keyword.put(opts, :stream_epoch, epoch)
        )

  @doc "Reset the send direction while guaranteeing delivery of the admitted prefix."
  @spec reset_stream_at(
          StreamHandle.t(),
          non_neg_integer(),
          non_neg_integer(),
          operation_options()
        ) :: {:ok, reference()} | failure()
  def reset_stream_at(
        %StreamHandle{
          connection: %ConnectionHandle{id: pid, generation: generation},
          id: id,
          epoch: epoch
        },
        code,
        reliable_size,
        opts \\ []
      ),
      do:
        Connection.reset_public_stream_at(
          pid,
          generation,
          id,
          code,
          reliable_size,
          Keyword.put(opts, :stream_epoch, epoch)
        )

  @spec stop_stream(StreamHandle.t(), non_neg_integer(), operation_options()) ::
          {:ok, reference()} | failure()
  def stop_stream(
        %StreamHandle{
          connection: %ConnectionHandle{id: pid, generation: generation},
          id: id,
          epoch: epoch
        },
        code,
        opts \\ []
      ),
      do:
        Connection.stop_public_stream(
          pid,
          generation,
          id,
          code,
          Keyword.put(opts, :stream_epoch, epoch)
        )

  @spec close(ConnectionHandle.t(), non_neg_integer(), binary(), operation_options()) ::
          :ok | failure()
  def close(
        %ConnectionHandle{id: pid, generation: generation},
        code \\ 0,
        reason \\ <<>>,
        opts \\ []
      ),
      do: Connection.close_public(pid, generation, code, reason, opts)

  @spec capabilities() :: %{
          datagram: true,
          delivery: :pull,
          http3: false,
          io: [:external | :standalone, ...],
          max_write_bytes: 16_384,
          migration: %{peer: [:server, ...], local: [:client, ...]},
          resumption: true,
          streams: [:bidi | :uni, ...],
          version: 1
        }
  def capabilities,
    do: %{
      version: 1,
      streams: [:bidi, :uni],
      max_write_bytes: 16_384,
      delivery: :pull,
      io: [:standalone, :external],
      datagram: true,
      migration: %{peer: [:server], local: [:client]},
      http3: false,
      resumption: true
    }
end
