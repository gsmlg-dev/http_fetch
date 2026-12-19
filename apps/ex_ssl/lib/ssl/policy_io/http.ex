defmodule SSL.PolicyIO.HTTP do
  @moduledoc false
  alias SSL.PolicyIO.Bounded

  alias SSL.PolicyIO
  @header 16_384
  @body 16_777_216
  @slice 65_536
  @destination_limit 32

  @type destination_policy :: %{
          optional(:allow) => [{String.t(), :inet.port_number(), :inet.ip_address()}],
          optional(:deny) => [{:inet.ip_address(), 0..128}]
        }

  def get(context, url, timeout, destination_policy \\ %{}) do
    with true <- valid_destination_policy?(destination_policy) do
      deadline =
        if context.deadline == :infinity,
          do: PolicyIO.now() + timeout,
          else: min(context.deadline, PolicyIO.now() + timeout)

      fetch(%{context | deadline: deadline}, to_string(url), context, destination_policy)
    else
      _ -> {:error, :policy_http_failed}
    end
  catch
    _, _ -> {:error, :policy_http_failed}
  end

  defp fetch(context, url, settlement, destination_policy) when byte_size(url) <= @header do
    with %URI{scheme: "http", host: host, userinfo: nil, fragment: nil} = uri <- URI.parse(url),
         true <- is_binary(host) and byte_size(host) in 1..253,
         {:ok, addresses} <- addresses(host, context.deadline) do
      port = uri.port || 80

      approved =
        Enum.filter(addresses, fn {_family, address} ->
          destination_allowed?(host, port, address, destination_policy)
        end)

      candidates(context, uri, approved, settlement, destination_policy)
    else
      {:error, :policy_capacity} = error -> error
      _ -> {:error, :policy_http_failed}
    end
  end

  defp fetch(_, _, _, _), do: {:error, :policy_capacity}

  defp candidates(_, _, [], _, _), do: {:error, :policy_http_failed}

  defp candidates(context, uri, [{family, address} | rest], settlement, destination_policy) do
    with {:ok, generation, token} <- PolicyIO.call(context, :http),
         :ok <- available(context),
         {:ok, socket} <- :socket.open(family, :stream, :tcp) do
      result =
        try do
          with :use <-
                 PolicyIO.request(
                   context.observer,
                   {:policy, context.capability, {:http_enroll, generation, token, socket}},
                   settlement.deadline
                 ),
               :ok <- :socket.setopt(socket, :otp, :rcvbuf, @slice),
               :ok <- :socket.setopt(socket, :socket, :linger, %{onoff: false, linger: 0}),
               :ok <- available(context),
               :ok <-
                 :socket.connect(
                   socket,
                   %{family: family, addr: address, port: uri.port || 80},
                   PolicyIO.remaining(context.deadline)
                 ),
               :ok <- available(context),
               :ok <- :socket.send(socket, request(uri), PolicyIO.remaining(context.deadline)) do
            response(socket, context, <<>>)
          else
            _ -> {:error, :policy_http_failed}
          end
        after
          close(socket, settlement, generation)
        end

      case PolicyIO.settled(settlement, generation) do
        :ok ->
          case result do
            {:redirect, location} ->
              fetch(
                context,
                URI.merge(uri, location) |> URI.to_string(),
                settlement,
                destination_policy
              )

            {:error, :policy_http_failed} when rest != [] ->
              candidates(context, uri, rest, settlement, destination_policy)

            other ->
              other
          end

        _ ->
          {:error, :policy_io_unconfirmed}
      end
    else
      {:error, :auxiliary_limit} -> {:error, :policy_capacity}
      _ -> {:error, :policy_io_unconfirmed}
    end
  end

  @doc false
  @spec valid_destination_policy?(term()) :: boolean()
  def valid_destination_policy?(policy) when is_map(policy) and map_size(policy) <= 2 do
    Enum.all?(Map.keys(policy), &(&1 in [:allow, :deny])) and
      bounded_all?(Map.get(policy, :allow, []), &valid_exception?/1) and
      bounded_all?(Map.get(policy, :deny, []), &valid_range?/1)
  catch
    _, _ -> false
  end

  def valid_destination_policy?(_), do: false

  @doc false
  @spec destination_allowed?(
          String.t(),
          :inet.port_number(),
          :inet.ip_address(),
          destination_policy()
        ) :: boolean()
  def destination_allowed?(host, port, address, policy) do
    valid_destination_policy?(policy) and valid_host?(host) and valid_port?(port) and
      valid_address?(address) and
      not denied_address?(address, policy) and
      (allowed_exception?(host, port, address, policy) or public_address?(address))
  catch
    _, _ -> false
  end

  @doc false
  @spec public_address?(term()) :: boolean()
  def public_address?({_, _, _, _} = address) do
    if valid_address?(address) do
      case address do
        {0, _, _, _} -> false
        {10, _, _, _} -> false
        {100, second, _, _} when second in 64..127 -> false
        {127, _, _, _} -> false
        {169, 254, _, _} -> false
        {172, second, _, _} when second in 16..31 -> false
        {192, 0, 0, _} -> false
        {192, 0, 2, _} -> false
        {192, 88, 99, _} -> false
        {192, 168, _, _} -> false
        {198, second, _, _} when second in 18..19 -> false
        {198, 51, 100, _} -> false
        {203, 0, 113, _} -> false
        {first, _, _, _} when first in 224..255 -> false
        _ -> true
      end
    else
      false
    end
  end

  def public_address?({0, 0, 0, 0, 0, 0, high, low} = address),
    do: public_embedded_ipv4?(address, high, low)

  # IPv4-mapped, NAT64 and 6to4 destinations inherit the embedded IPv4 scope.
  def public_address?({0, 0, 0, 0, 0, 0xFFFF, high, low} = address),
    do: public_embedded_ipv4?(address, high, low)

  def public_address?({0x64, 0xFF9B, 0, 0, 0, 0, high, low} = address),
    do: public_embedded_ipv4?(address, high, low)

  def public_address?({0x2002, high, low, _, _, _, _, _} = address),
    do: public_embedded_ipv4?(address, high, low)

  def public_address?({first, second, _, _, _, _, _, _} = address) do
    if valid_address?(address) do
      cond do
        first not in 0x2000..0x3FFF -> false
        first == 0x2001 and second in 0..0x01FF -> false
        first == 0x2001 and second == 0x0DB8 -> false
        first == 0x3FFF and second in 0..0x0FFF -> false
        true -> true
      end
    else
      false
    end
  end

  def public_address?(_), do: false

  defp bounded_all?(values, predicate) do
    case Bounded.list(values, @destination_limit) do
      {:ok, values} -> Enum.all?(values, predicate)
      _ -> false
    end
  end

  defp valid_exception?({host, port, address}) do
    valid_host?(host) and valid_port?(port) and valid_address?(address)
  end

  defp valid_exception?(_), do: false

  defp valid_range?({address, prefix}) do
    valid_address?(address) and is_integer(prefix) and
      ((tuple_size(address) == 4 and prefix in 0..32) or
         (tuple_size(address) == 8 and prefix in 0..128))
  end

  defp valid_range?(_), do: false

  defp valid_address?({a, b, c, d}),
    do:
      is_integer(a) and a in 0..255 and is_integer(b) and b in 0..255 and is_integer(c) and
        c in 0..255 and is_integer(d) and d in 0..255

  defp valid_address?({a, b, c, d, e, f, g, h}),
    do:
      is_integer(a) and a in 0..65_535 and is_integer(b) and b in 0..65_535 and
        is_integer(c) and c in 0..65_535 and is_integer(d) and d in 0..65_535 and
        is_integer(e) and e in 0..65_535 and is_integer(f) and f in 0..65_535 and
        is_integer(g) and g in 0..65_535 and is_integer(h) and h in 0..65_535

  defp valid_address?(_), do: false

  defp valid_host?(host) do
    is_binary(host) and String.valid?(host) and byte_size(host) in 1..253 and
      not String.contains?(host, ["\r", "\n"])
  end

  defp valid_port?(port), do: is_integer(port) and port in 1..65_535

  defp allowed_exception?(host, port, address, policy) do
    Enum.any?(Map.get(policy, :allow, []), fn {allowed_host, allowed_port, allowed_address} ->
      String.downcase(allowed_host) == String.downcase(host) and allowed_port == port and
        allowed_address == address
    end)
  end

  defp denied_address?(address, policy) do
    Enum.any?(Map.get(policy, :deny, []), fn {network, prefix} ->
      prefix_match?(address, network, prefix)
    end)
  end

  defp prefix_match?(address, network, prefix) do
    address = address_bytes(address)
    network = address_bytes(network)

    if byte_size(address) == byte_size(network) do
      <<address_prefix::bitstring-size(prefix), _::bitstring>> = address
      <<network_prefix::bitstring-size(prefix), _::bitstring>> = network
      address_prefix == network_prefix
    else
      false
    end
  end

  defp address_bytes({a, b, c, d}), do: <<a, b, c, d>>

  defp address_bytes({a, b, c, d, e, f, g, h}),
    do: <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>>

  defp ipv4(high, low),
    do: {div(high, 256), rem(high, 256), div(low, 256), rem(low, 256)}

  defp public_embedded_ipv4?(address, high, low),
    do: valid_address?(address) and public_address?(ipv4(high, low))

  # Serialize native close with retirement before entering it. A timed-out
  # grant is unknown acceptance, so owner exit is the only safe fallback.
  defp close(socket, context, generation) do
    deadline = PolicyIO.now() + 1_000

    deadline =
      if context.deadline == :infinity, do: deadline, else: min(deadline, context.deadline)

    case PolicyIO.request(
           context.observer,
           {:policy, context.capability, {:http_close_begin, generation, socket, deadline}},
           deadline
         ) do
      {:ok, nonce, bound} ->
        if PolicyIO.now() >= bound, do: Process.exit(self(), :kill)
        _ = :socket.close(socket)

        # Completion is cleanup-only and may follow the setup deadline. The
        # observer's original grace remains the authorization bound.
        case PolicyIO.request(
               context.observer,
               {:policy, context.capability, {:http_close_finish, generation, nonce}},
               PolicyIO.now() + 1_000
             ) do
          :ok -> :ok
          _ -> Process.exit(self(), :kill)
        end

      _ ->
        Process.exit(self(), :kill)
    end
  end

  defp addresses(host, deadline) do
    name = String.to_charlist(host)

    case :inet.parse_address(name) do
      {:ok, address} when tuple_size(address) == 4 ->
        {:ok, [{:inet, address}]}

      {:ok, address} when tuple_size(address) == 8 ->
        {:ok, [{:inet6, address}]}

      _ ->
        Enum.reduce_while([:inet, :inet6], {:ok, []}, fn family, {:ok, acc} ->
          resolve_family(name, family, deadline, acc)
        end)
    end
  end

  defp resolve_family(name, family, deadline, acc) do
    case :inet.getaddrs(name, family, PolicyIO.remaining(deadline)) do
      {:ok, values} ->
        with {:ok, values} <- Bounded.list(values, 32),
             {:ok, combined} <-
               Bounded.list(acc ++ Enum.map(values, &{family, &1}), 32) do
          {:cont, {:ok, combined}}
        else
          error -> {:halt, error}
        end

      _ ->
        {:cont, {:ok, acc}}
    end
  end

  defp available(context) do
    if PolicyIO.remaining(context.deadline) > 0 and Process.alive?(context.observer),
      do: :ok,
      else: {:error, :policy_http_failed}
  end

  defp request(uri) do
    path = (uri.path || "/") <> if(uri.query, do: "?" <> uri.query, else: "")
    authority = if String.contains?(uri.host, ":"), do: "[" <> uri.host <> "]", else: uri.host

    host =
      authority <> if(uri.port in [nil, 80], do: "", else: ":" <> Integer.to_string(uri.port))

    if String.contains?(path <> host, ["\r", "\n"]), do: throw(:invalid_uri)

    [
      "GET ",
      path,
      " HTTP/1.1\r\nHost: ",
      host,
      "\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n"
    ]
  end

  defp response(socket, context, buffer) do
    case :binary.match(buffer, "\r\n\r\n") do
      {position, 4} when position + 4 <= @header ->
        <<headers::binary-size(^position), _::32, rest::binary>> = buffer

        with {:ok, status, headers} <- headers(headers) do
          response_body(status, headers, socket, context, rest)
        end

      :nomatch when byte_size(buffer) < @header ->
        with {:ok, bytes} <- recv(socket, context, @header - byte_size(buffer)),
             do: response(socket, context, buffer <> bytes)

      _ ->
        {:error, :policy_capacity}
    end
  end

  defp response_body(status, headers, socket, context, rest) do
    cond do
      status in [301, 302, 303, 307, 308] ->
        case headers["location"] do
          nil -> {:error, :policy_http_failed}
          location -> {:redirect, location}
        end

      status == 200 ->
        body(socket, context, headers, rest)

      true ->
        {:error, :policy_http_failed}
    end
  end

  defp headers(bytes) do
    [status | fields] = String.split(bytes, "\r\n")

    with ["HTTP/1." <> minor, code | _] when minor in ["0", "1"] <- String.split(status, " "),
         {number, ""} <- Integer.parse(code) do
      Enum.reduce_while(fields, {:ok, number, %{}}, fn field, {:ok, number, headers} ->
        header(field, number, headers)
      end)
    else
      _ -> {:error, :policy_http_failed}
    end
  end

  defp header(field, number, headers) do
    case String.split(field, ":", parts: 2) do
      [name, value] ->
        name = String.downcase(name)

        if Map.has_key?(headers, name),
          do: {:halt, {:error, :policy_http_failed}},
          else: {:cont, {:ok, number, Map.put(headers, name, String.trim(value))}}

      _ ->
        {:halt, {:error, :policy_http_failed}}
    end
  end

  defp body(socket, context, headers, rest) do
    cond do
      Map.get(headers, "content-encoding", "identity") != "identity" ->
        {:error, :policy_http_failed}

      headers["transfer-encoding"] == "chunked" and not Map.has_key?(headers, "content-length") ->
        chunks(socket, context, rest, [], 0, 0)

      Map.has_key?(headers, "transfer-encoding") ->
        {:error, :policy_http_failed}

      Map.has_key?(headers, "content-length") ->
        case Integer.parse(headers["content-length"]) do
          {size, ""} when size >= 0 and size <= @body -> fixed(socket, context, rest, size, [])
          _ -> {:error, :policy_capacity}
        end

      true ->
        until_close(socket, context, rest, [], 0)
    end
  end

  defp fixed(_socket, _context, bytes, remaining, acc) when byte_size(bytes) == remaining,
    do: {:ok, IO.iodata_to_binary(Enum.reverse([bytes | acc]))}

  defp fixed(socket, context, bytes, remaining, acc) when byte_size(bytes) < remaining do
    with {:ok, next} <- recv(socket, context, min(@slice, remaining - byte_size(bytes))),
         do: fixed(socket, context, next, remaining - byte_size(bytes), [bytes | acc])
  end

  defp fixed(_, _, _, _, _), do: {:error, :policy_http_failed}

  defp until_close(socket, context, bytes, acc, total) when total + byte_size(bytes) <= @body do
    case recv(socket, context, min(@slice, @body - total - byte_size(bytes) + 1)) do
      {:ok, next} -> until_close(socket, context, next, [bytes | acc], total + byte_size(bytes))
      {:error, :closed} -> {:ok, IO.iodata_to_binary(Enum.reverse([bytes | acc]))}
      _ -> {:error, :policy_http_failed}
    end
  end

  defp until_close(_, _, _, _, _), do: {:error, :policy_capacity}

  defp chunks(_, _, _, _, _, count) when count >= 65_536, do: {:error, :policy_capacity}

  defp chunks(socket, context, buffer, acc, total, count) do
    with {:ok, line, rest} <- line(socket, context, buffer),
         {size, ""} when size >= 0 <- Integer.parse(hd(String.split(line, ";", parts: 2)), 16),
         true <- total + size <= @body do
      if size == 0 do
        with {:ok, <<>>, <<>>} <- line(socket, context, rest),
             do: {:ok, IO.iodata_to_binary(Enum.reverse(acc))}
      else
        with {:ok, framed, tail} <- take(socket, context, rest, size + 2),
             <<data::binary-size(^size), "\r\n">> <- framed do
          chunks(socket, context, tail, [data | acc], total + size, count + 1)
        else
          _ -> {:error, :policy_http_failed}
        end
      end
    else
      false -> {:error, :policy_capacity}
      _ -> {:error, :policy_http_failed}
    end
  end

  defp line(socket, context, buffer) do
    case :binary.match(buffer, "\r\n") do
      {position, 2} when position <= @header ->
        <<line::binary-size(^position), _::16, rest::binary>> = buffer
        {:ok, line, rest}

      :nomatch when byte_size(buffer) < @header ->
        with {:ok, next} <- recv(socket, context, min(@slice, @header - byte_size(buffer))),
             do: line(socket, context, buffer <> next)

      _ ->
        {:error, :policy_capacity}
    end
  end

  defp take(_, _, buffer, size) when byte_size(buffer) >= size do
    <<data::binary-size(^size), rest::binary>> = buffer
    {:ok, data, rest}
  end

  defp take(socket, context, buffer, size) do
    with {:ok, bytes} <- recv(socket, context, min(@slice, size - byte_size(buffer))),
         do: take(socket, context, buffer <> bytes, size)
  end

  defp recv(socket, context, size) do
    with :ok <- available(context),
         :ok <- :socket.setopt(socket, :otp, :rcvbuf, {1, min(@slice, size)}) do
      :socket.recv(socket, 0, PolicyIO.remaining(context.deadline))
    end
  end
end
