defmodule SSL.ClientIdentity do
  @moduledoc false

  alias SSL.Capabilities
  alias SSL.ClientIdentity.Candidates
  alias SSL.Crypto.Signature
  alias SSL.PKIX

  @derive {Inspect, only: [:signature_schemes]}
  @enforce_keys [:chain, :private_key, :public_key, :signature_schemes]
  defstruct [:chain, :private_key, :public_key, :signature_schemes, tls12_signature_schemes: []]

  @type t :: %__MODULE__{
          chain: [binary()],
          private_key: term(),
          public_key: term(),
          signature_schemes: [non_neg_integer()],
          tls12_signature_schemes: [non_neg_integer()]
        }

  @max_certificates 16
  @max_certificate_bytes 262_144
  # Leaves room for CertificateVerify, Finished, and record overhead within
  # the current writer's one-MiB aggregate handshake output ceiling.
  @max_chain_bytes 524_288
  @max_pem_bytes 1_048_576
  @max_key_bytes 1_048_576
  @identity_keys [:cert, :certfile, :key, :keyfile, :password]
  @identity_options [:certs_keys | @identity_keys]
  # A password can unlock configured keys but cannot provide an identity by itself.
  @configured_identity_options (@identity_options -- [:password])
  @max_password_bytes 1_048_576
  @max_password_nodes 2_097_153
  @max_password_depth 64
  @rsa_encryption_oid {1, 2, 840, 113_549, 1, 1, 1}
  @rsa_pss_oid {1, 2, 840, 113_549, 1, 1, 10}
  @ec_oid {1, 2, 840, 10_045, 2, 1}
  @ed25519_oid {1, 3, 101, 112}

  @type config :: nil | t() | Candidates.t()

  @spec option_keys() :: [atom()]
  def option_keys, do: @identity_options

  @spec configured?(term()) :: boolean()
  def configured?(options) when is_list(options) do
    if Keyword.keyword?(options) do
      Enum.any?(@configured_identity_options, &Keyword.has_key?(options, &1))
    else
      true
    end
  end

  def configured?(_options), do: true

  @spec load(keyword()) :: {:ok, config()} | {:error, {:options, atom()}}
  def load(options) when is_list(options) do
    with :ok <- validate_options(options, @identity_options) do
      case Keyword.fetch(options, :certs_keys) do
        {:ok, entries} -> load_candidates(entries, 0, [], 0)
        :error -> load_single(options, false)
      end
    end
  end

  def load(_options), do: error(:invalid_identity_options)

  defp load_single(options, modern?) do
    with :ok <- validate_options(options, @identity_keys),
         {:ok, password} <- password_option(Keyword.fetch(options, :password)),
         {:ok, sources} <- sources(options) do
      case sources do
        :none -> {:ok, nil}
        {cert_source, key_source} -> load_sources(cert_source, key_source, password, modern?)
      end
    end
  end

  defp load_candidates([], _count, [], _bytes), do: {:ok, nil}

  defp load_candidates([], _count, identities, _bytes),
    do: Candidates.new(Enum.reverse(identities))

  defp load_candidates([_ | _], count, _identities, _bytes) when count >= 16,
    do: error(:identity_count_limit)

  defp load_candidates([entry | rest], count, identities, bytes)
       when is_map(entry) and map_size(entry) <= 5 do
    if map_size(entry) == 0 do
      load_candidates(rest, count + 1, identities, bytes)
    else
      options =
        entry
        |> prefer_direct(:cert, :certfile)
        |> prefer_direct(:key, :keyfile)
        |> Map.to_list()

      with {:ok, %__MODULE__{} = identity} <- load_single(options, true),
           next_bytes = bytes + Candidates.encoded_size(identity),
           true <- next_bytes <= 8_388_608 do
        load_candidates(rest, count + 1, [identity | identities], next_bytes)
      else
        false -> error(:identity_bytes_limit)
        {:ok, nil} -> error(:incomplete_identity)
        error -> error
      end
    end
  end

  defp load_candidates(_, _, _, _), do: error(:invalid_identity_collection)

  defp prefer_direct(map, direct, file) do
    if Map.has_key?(map, direct), do: Map.delete(map, file), else: map
  end

  defp validate_options(options, allowed) do
    if Keyword.keyword?(options) and
         Enum.all?(options, fn
           {key, _value} -> key in allowed
           _ -> false
         end) and Enum.uniq(Keyword.keys(options)) == Keyword.keys(options) do
      :ok
    else
      error(:unsupported_identity_option)
    end
  end

  defp sources(options) do
    cert = Keyword.fetch(options, :cert)
    certfile = Keyword.fetch(options, :certfile)
    key = Keyword.fetch(options, :key)
    keyfile = Keyword.fetch(options, :keyfile)

    cond do
      cert != :error and certfile != :error ->
        error(:conflicting_identity_sources)

      key != :error and keyfile != :error ->
        error(:conflicting_identity_sources)

      sources_absent?(cert, certfile) and sources_absent?(key, keyfile) ->
        {:ok, :none}

      certfile != :error and key == :error and keyfile == :error ->
        {:ok, {{:file, elem(certfile, 1)}, {:file, elem(certfile, 1)}}}

      sources_absent?(cert, certfile) or sources_absent?(key, keyfile) ->
        error(:incomplete_identity)

      true ->
        certificate_source =
          if cert != :error, do: {:der, elem(cert, 1)}, else: {:file, elem(certfile, 1)}

        private_key_source =
          if key != :error, do: {:der, elem(key, 1)}, else: {:file, elem(keyfile, 1)}

        {:ok, {certificate_source, private_key_source}}
    end
  end

  defp load_sources(cert_source, key_source, password, modern?) do
    with {:ok, chain} <- certificate_chain(cert_source, key_source, modern?),
         :ok <- validate_chain_order(chain),
         {:ok, private_key} <- private_key(key_source, password),
         {:ok, public_key} <- leaf_public_key(hd(chain)),
         schemes = matching_schemes(private_key, public_key, :tls13),
         tls12_schemes = matching_schemes(private_key, public_key, :tls12),
         true <- schemes != [] or tls12_schemes != [] do
      {:ok,
       %__MODULE__{
         chain: chain,
         private_key: private_key,
         public_key: public_key,
         signature_schemes: schemes,
         tls12_signature_schemes: tls12_schemes
       }}
    else
      false -> error(:key_certificate_mismatch)
      error -> error
    end
  end

  defp certificate_chain({:der, der}, _key_source, _) when is_binary(der),
    do: checked_chain([der])

  defp certificate_chain({:der, ders}, _key_source, _) when is_list(ders), do: checked_chain(ders)
  defp certificate_chain({:der, _}, _key_source, _), do: error(:invalid_certificate)

  defp certificate_chain({:file, path}, key_source, modern?) do
    with {:ok, pem} <- read_bounded(path, @max_pem_bytes),
         {:ok, entries} <- pem_entries(pem),
         certs when certs != [] <- for({:Certificate, der, :not_encrypted} <- entries, do: der),
         true <- valid_certificate_entries?(entries, same_file?(path, key_source), modern?) do
      checked_chain(certs)
    else
      _ -> error(:invalid_certificate_file)
    end
  end

  defp valid_certificate_entries?(entries, same_file?, modern?) do
    keys = Enum.reject(entries, fn {type, _, _} -> type == :Certificate end)

    Enum.all?(keys, fn {type, _, _} -> private_key_pem_type?(type) end) and
      cond do
        same_file? -> length(keys) == 1
        modern? -> length(keys) <= 1
        true -> keys == []
      end
  end

  defp same_file?(cert_path, {:file, key_path}) do
    case {normalize_path(cert_path), normalize_path(key_path)} do
      {{:ok, left}, {:ok, right}} -> left == right
      _ -> false
    end
  end

  defp same_file?(_, _), do: false

  defp checked_chain(chain) do
    case PKIX.decode_chain(chain,
           max_certificates: @max_certificates,
           max_der_bytes: @max_certificate_bytes,
           max_total_der_bytes: @max_chain_bytes
         ) do
      {:ok, _decoded} -> {:ok, chain}
      _ -> error(:invalid_certificate_chain)
    end
  end

  defp validate_chain_order([_]), do: :ok

  defp validate_chain_order(chain) do
    if Enum.uniq(chain) == chain do
      chain
      |> Enum.chunk_every(2, 1, :discard)
      |> Enum.reduce_while(:ok, fn [child_der, issuer_der], :ok ->
        with {:ok, child} <- decode_certificate(child_der),
             {:ok, issuer} <- decode_certificate(issuer_der),
             true <- :public_key.pkix_is_issuer(child, issuer),
             {:ok, issuer_key} <- certificate_public_key(issuer),
             true <- :public_key.pkix_verify(child_der, issuer_key) do
          {:cont, :ok}
        else
          _ -> {:halt, error(:invalid_chain_order)}
        end
      end)
    else
      error(:invalid_chain_order)
    end
  catch
    _, _ -> error(:invalid_chain_order)
  end

  defp private_key({:der, {type, der}}, _password)
       when type in [:RSAPrivateKey, :ECPrivateKey, :PrivateKeyInfo] and is_binary(der) and
              byte_size(der) <= @max_key_bytes do
    decode_private_key({type, der, :not_encrypted}, :absent)
  end

  defp private_key({:der, _}, _password), do: error(:unsupported_private_key)

  defp private_key({:file, path}, password) do
    with {:ok, pem} <- read_bounded(path, @max_pem_bytes),
         {:ok, entries} <- pem_entries(pem),
         [entry] <- Enum.reject(entries, fn {type, _, _} -> type == :Certificate end),
         true <- private_key_pem_type?(elem(entry, 0)),
         {:ok, resolved} <- resolve_password(password) do
      decode_private_key(entry, resolved)
    else
      _ -> error(:unsupported_private_key)
    end
  end

  defp private_key_pem_type?(type), do: type in [:RSAPrivateKey, :ECPrivateKey, :PrivateKeyInfo]

  defp decode_private_key(entry, password) do
    key =
      case elem(entry, 2) do
        :not_encrypted ->
          :public_key.pem_entry_decode(entry)

        _ ->
          :ok = SSL.ClientIdentity.Encryption.validate(entry, password)
          # Older public decoders require a list despite their documented iodata API.
          :public_key.pem_entry_decode(entry, :binary.bin_to_list(password))
      end

    case key do
      {:RSAPrivateKey, _, _, _, _, _, _, _, _, _, _} ->
        {:ok, key}

      {:ECPrivateKey, _, _, _, _, _} ->
        {:ok, key}

      {{:RSAPrivateKey, _, _, _, _, _, _, _, _, _, _}, {:"RSASSA-PSS-params", _, _, _, _}} ->
        {:ok, key}

      _ ->
        error(:unsupported_private_key)
    end
  catch
    _, _ -> error(:unsupported_private_key)
  end

  defp password_option(:error), do: {:ok, :absent}

  defp password_option({:ok, callback}) when is_function(callback, 0),
    do: {:ok, {:callback, callback}}

  defp password_option({:ok, value}), do: password_bytes(value)

  defp resolve_password({:callback, callback}) do
    password_bytes(callback.())
  catch
    _, _ -> error(:invalid_password)
  end

  defp resolve_password(password), do: {:ok, password}

  defp password_bytes(value) when is_binary(value) or is_list(value) do
    with :ok <- password_walk([{value, 0, false}], 0, 0) do
      {:ok, IO.iodata_to_binary(value)}
    end
  catch
    _, _ -> error(:invalid_password)
  end

  defp password_bytes(_), do: error(:invalid_password)

  # Bound traversal before flattening; flat list tails do not add nesting depth.
  defp password_walk(_, bytes, nodes)
       when bytes > @max_password_bytes or nodes > @max_password_nodes,
       do: error(:invalid_password)

  defp password_walk([], _bytes, _nodes), do: :ok

  defp password_walk([{value, _depth, _tail?} | rest], bytes, nodes) when is_binary(value),
    do: password_walk(rest, bytes + byte_size(value), nodes + 1)

  defp password_walk([{value, _depth, false} | rest], bytes, nodes)
       when is_integer(value) and value in 0..255,
       do: password_walk(rest, bytes + 1, nodes + 1)

  defp password_walk([{[], depth, tail?} | rest], bytes, nodes)
       when tail? or depth < @max_password_depth,
       do: password_walk(rest, bytes, nodes + 1)

  defp password_walk([{[head | tail], depth, tail?} | rest], bytes, nodes)
       when tail? or depth < @max_password_depth do
    depth = if tail?, do: depth, else: depth + 1
    password_walk([{head, depth, false}, {tail, depth, true} | rest], bytes, nodes + 1)
  end

  defp password_walk(_, _, _), do: error(:invalid_password)

  defp matching_schemes(private_key, public_key, version) do
    digest = :crypto.hash(:sha256, "ex_ssl client identity key match")
    kind = if version == :tls12, do: :tls12_signature_algorithm, else: :signature_algorithm

    Capabilities.identifiers(kind)
    |> Enum.filter(fn id ->
      is_integer(id) and matches_key?(id, private_key, public_key, digest, version)
    end)
  end

  defp matches_key?(id, private_key, public_key, digest, :tls12) do
    case Signature.sign_message(id, private_key, digest) do
      {:ok, signature} -> Signature.verify_message(id, public_key, digest, signature) == :ok
      _ -> false
    end
  end

  defp matches_key?(id, private_key, public_key, digest, :tls13) do
    case Signature.sign_client(id, private_key, :sha256, digest) do
      {:ok, signature} ->
        Signature.verify_client(id, public_key, :sha256, digest, signature) == :ok

      _ ->
        false
    end
  end

  defp leaf_public_key(der) do
    with {:ok, certificate} <- decode_certificate(der) do
      certificate_public_key_info(certificate)
    end
  end

  defp certificate_public_key(certificate) do
    with {:ok, info} <- certificate_public_key_info(certificate) do
      case info do
        {@rsa_pss_oid, key, _} -> {:ok, key}
        {@ed25519_oid, point, params} -> {:ok, {point, params}}
        key -> {:ok, key}
      end
    end
  end

  defp certificate_public_key_info(certificate) do
    case certificate |> elem(1) |> elem(7) do
      {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @rsa_encryption_oid, _},
       {:RSAPublicKey, _, _} = key} ->
        {:ok, key}

      {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @rsa_pss_oid, params},
       {:RSAPublicKey, _, _} = key} ->
        {:ok, {@rsa_pss_oid, key, params}}

      {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @ec_oid, params}, {:ECPoint, _} = key} ->
        {:ok, {key, params}}

      {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @ed25519_oid, :asn1_NOVALUE},
       {:ECPoint, _} = key} ->
        {:ok, {@ed25519_oid, key, {:namedCurve, @ed25519_oid}}}

      _ ->
        error(:unsupported_certificate_key)
    end
  catch
    _, _ -> error(:unsupported_certificate_key)
  end

  defp decode_certificate(der) do
    {:ok, :public_key.pkix_decode_cert(der, :otp)}
  catch
    _, _ -> error(:invalid_certificate)
  end

  defp read_bounded(path, max_bytes) do
    with {:ok, path} <- normalize_path(path),
         {:ok, io} <- File.open(path, [:read, :binary]) do
      try do
        case IO.binread(io, max_bytes + 1) do
          bytes
          when is_binary(bytes) and byte_size(bytes) >= 1 and byte_size(bytes) <= max_bytes ->
            {:ok, bytes}

          _ ->
            error(:invalid_or_oversized_file)
        end
      after
        File.close(io)
      end
    else
      _ -> error(:invalid_or_oversized_file)
    end
  end

  defp normalize_path(path) when is_binary(path) and byte_size(path) > 0, do: {:ok, path}

  defp normalize_path(path) when is_list(path) do
    try do
      {:ok, List.to_string(path)}
    rescue
      _ -> error(:invalid_file_path)
    end
  end

  defp normalize_path(_), do: error(:invalid_file_path)

  defp pem_entries(pem) do
    case :public_key.pem_decode(pem) do
      [] -> error(:invalid_pem)
      entries when is_list(entries) -> {:ok, entries}
    end
  catch
    _, _ -> error(:invalid_pem)
  end

  defp error(reason), do: {:error, {:options, reason}}

  defp sources_absent?(direct, file), do: direct == :error and file == :error
end
