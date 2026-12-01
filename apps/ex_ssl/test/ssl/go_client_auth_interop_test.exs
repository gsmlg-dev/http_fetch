defmodule SSL.GoClientAuthInteropTest do
  use ExUnit.Case, async: false

  alias ExSSL.TestSupport.ClientAuthFixtures

  @moduletag :integration
  @peer_source Path.expand("../support/go_mtls_peer.go", __DIR__)
  @request "GET / HTTP/1.1\r\nHost: exssl.test\r\nConnection: close\r\n\r\n"
  @timeout 5_000

  setup_all do
    directory =
      Path.join(System.tmp_dir!(), "exssl-go-mtls-#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(directory) end)
    fixtures = ClientAuthFixtures.create(directory)

    executable = Path.join(directory, "go-mtls-peer")
    go = System.find_executable("go") || flunk("Go is required for TLS interop")

    assert {_, 0} =
             System.cmd(go, ["build", "-o", executable, @peer_source], stderr_to_stdout: true)

    {:ok, executable: executable, fixtures: fixtures}
  end

  setup %{executable: executable, fixtures: fixtures} do
    handle =
      Port.open({:spawn_executable, executable}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        {:line, 1_024},
        args: [fixtures.ca.certificate, fixtures.server.certificate, fixtures.server.key]
      ])

    receive do
      {^handle, {:data, {:eol, line}}} ->
        assert {port, ""} = Integer.parse(line), "Go peer failed to start: #{line}"
        {:ok, port: port}

      {^handle, {:exit_status, status}} ->
        flunk("Go peer exited during startup with status #{status}")
    after
      @timeout -> flunk("Go peer did not report its listening port")
    end
  end

  test "OTP authenticates against the same Go TLS 1.3 peer", context do
    exchange_http(:ssl, context, context.fixtures.rsa)
  end

  for identity <- [:rsa, :ec] do
    test "Go TLS 1.3 authenticates the #{identity} identity and serves HTTP", context do
      exchange_http(SSL, context, context.fixtures[unquote(identity)])
    end
  end

  test "Go TLS 1.3 rejects an ExSSL connection without a client certificate", context do
    options = options(context.fixtures)

    result =
      case SSL.connect(~c"127.0.0.1", context.port, options, @timeout) do
        {:ok, socket} ->
          try do
            SSL.recv(socket, 0, @timeout)
          after
            SSL.close(socket)
          end

        {:error, _} = error ->
          error
      end

    assert {:error, {:tls_alert, {:certificate_required, _}}} = result
  end

  defp exchange_http(backend, context, identity) do
    options =
      options(context.fixtures) ++
        [
          certfile: String.to_charlist(identity.certificate),
          keyfile: String.to_charlist(identity.key)
        ]

    assert {:ok, socket} = backend.connect(~c"127.0.0.1", context.port, options, @timeout)

    try do
      assert backend.peercert(socket) == {:ok, context.fixtures.server.der}
      assert {:ok, [protocol: :"tlsv1.3"]} = backend.connection_information(socket, [:protocol])
      assert :ok = backend.send(socket, @request)
      response = receive_response(backend, socket, "")

      assert ["HTTP/1.1 200 OK\r\n" <> _, fingerprint] =
               String.split(response, "\r\n\r\n", parts: 2)

      assert fingerprint == Base.encode16(:crypto.hash(:sha256, identity.der), case: :lower)
    after
      backend.close(socket)
    end
  end

  defp receive_response(backend, socket, received) when byte_size(received) < 1_024 do
    case backend.recv(socket, 0, @timeout) do
      {:ok, bytes} -> receive_response(backend, socket, received <> bytes)
      {:error, :closed} -> received
      error -> flunk("Go peer did not serve HTTP: #{inspect(error)}")
    end
  end

  defp options(fixtures) do
    [
      cacerts: [fixtures.ca.der],
      server_name_indication: ~c"exssl.test",
      active: false,
      mode: :binary,
      verify: :verify_peer,
      versions: [:"tlsv1.3"]
    ]
  end
end
