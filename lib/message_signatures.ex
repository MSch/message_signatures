defmodule MessageSignatures do
  @moduledoc """
  RFC 9421 HTTP Message Signatures: create and verify signatures over HTTP
  message components.

  Composition with `http_digest` (RFC 9530): this package signs and
  verifies the `content-digest` header as a covered component. Validating
  that the digest matches the body is `HTTPDigest.verify_content/3`'s job.
  """

  alias MessageSignatures.{
    Algorithms,
    Error,
    Message,
    SignatureBase,
    SignatureParams,
    StructuredField
  }

  @sign_opts [:key, :key_id, :label, :components, :params, :sf_types]
  @param_order [:created, :expires, :nonce, :alg, :keyid, :tag]

  @doc """
  Signs a message, returning `[{"signature-input", value}, {"signature", value}]`.

  Options: `:key` (`{algorithm, material}`, see `MessageSignatures.Key`),
  `:key_id`, `:label` (default `"sig1"`), `:components` (defaults:
  `["@method", "@target-uri"]` for requests, `["@status"]` for responses),
  `:params` (default `[created: :now]`), and `:sf_types`.
  """
  @spec sign(Message.t(), keyword()) :: {:ok, [{String.t(), String.t()}]} | {:error, Error.t()}
  def sign(%Message{} = message, opts) do
    opts = Keyword.validate!(opts, @sign_opts)
    sf_types = fetch_sf_types!(opts)

    with {:ok, {alg, material}} <- fetch_key(opts),
         {:ok, label} <- fetch_label(opts),
         {:ok, signature_params} <- build_sign_params(message, alg, opts),
         {:ok, base} <- SignatureBase.build(message, signature_params, sf_types: sf_types),
         {:ok, signature} <- do_sign(alg, material, base),
         {:ok, signature_input} <- SignatureParams.serialize(signature_params),
         {:ok, signature_value} <- serialize_signature_dict(label, signature) do
      {:ok,
       [
         {"signature-input", label <> "=" <> signature_input},
         {"signature", signature_value}
       ]}
    end
  end

  @doc """
  Builds the signature base without signing.

  Parameters use the same expansion as `sign/2`; when supplied here, `:alg`
  must be its IANA string because no key tuple is available to derive it.
  """
  @spec signature_base(Message.t(), [String.t()], keyword()) ::
          {:ok, String.t()} | {:error, Error.t()}
  def signature_base(%Message{} = message, components, params \\ []) do
    validate_params_keyword!(params)
    {sf_types, params} = Keyword.pop(params, :sf_types, %{})
    sf_types = validate_sf_types!(sf_types)

    with :ok <- validate_components(components),
         {:ok, expanded} <- expand_params(params, nil),
         {:ok, signature_params} <- SignatureParams.new(components, expanded) do
      SignatureBase.build(message, signature_params, sf_types: sf_types)
    end
  end

  defp fetch_key(opts) do
    case opts[:key] do
      {alg, material} ->
        if Algorithms.known?(alg) do
          {:ok, {alg, material}}
        else
          {:error, %Error{reason: :unknown_algorithm, algorithm: alg}}
        end

      _ ->
        raise ArgumentError, "sign/2 requires key: {algorithm, material}"
    end
  end

  defp fetch_label(opts) do
    label = Keyword.get(opts, :label)
    label = if is_nil(label), do: "sig1", else: label

    if is_binary(label) do
      case StructuredField.serialize_dictionary([{label, {:item, {:integer, 0}, []}}]) do
        {:ok, _} -> {:ok, label}
        {:error, _} -> {:error, %Error{reason: :malformed_signature_input, label: label}}
      end
    else
      {:error, %Error{reason: :malformed_signature_input, label: label}}
    end
  end

  defp build_sign_params(message, alg, opts) do
    components = Keyword.get(opts, :components)
    components = if is_nil(components), do: default_components(message), else: components
    params = Keyword.get(opts, :params)
    params = if is_nil(params), do: [created: :now], else: params
    key_id = Keyword.get(opts, :key_id)

    with :ok <- validate_components(components),
         {:ok, expanded} <- expand_params(params, alg, key_id),
         {:ok, signature_params} <- SignatureParams.new(components, expanded) do
      {:ok, signature_params}
    end
  end

  defp validate_components(components) when is_list(components) do
    if Enum.all?(components, &is_binary/1), do: :ok, else: malformed_params(:invalid_components)
  end

  defp validate_components(_components), do: malformed_params(:invalid_components)

  defp default_components(%Message{kind: :request}), do: ["@method", "@target-uri"]
  defp default_components(%Message{kind: :response}), do: ["@status"]

  defp expand_params(params, signing_alg, key_id \\ nil)

  defp expand_params(params, signing_alg, key_id) when is_list(params) do
    if Keyword.keyword?(params) do
      do_expand_params(params, signing_alg, key_id)
    else
      malformed_params(:invalid_params)
    end
  end

  defp expand_params(_params, _signing_alg, _key_id), do: malformed_params(:invalid_params)

  defp do_expand_params(params, signing_alg, key_id) do
    with {:ok, created} <- expand_created(params),
         {:ok, expires} <- expand_expires(params, created),
         {:ok, alg} <- expand_alg(Keyword.get(params, :alg), signing_alg) do
      values = %{
        created: created,
        expires: expires,
        nonce: Keyword.get(params, :nonce),
        alg: alg,
        keyid: if(is_nil(key_id), do: Keyword.get(params, :keyid), else: key_id),
        tag: Keyword.get(params, :tag)
      }

      ordered = Enum.map(@param_order, &{&1, Map.fetch!(values, &1)})
      {:ok, Enum.reject(ordered, fn {_key, value} -> is_nil(value) end)}
    end
  end

  defp expand_created(params) do
    case Keyword.get(params, :created, :now) do
      :now -> {:ok, System.os_time(:second)}
      false -> {:ok, nil}
      integer when is_integer(integer) -> {:ok, integer}
      _ -> malformed_params(:invalid_created)
    end
  end

  defp expand_expires(params, created) do
    case {Keyword.get(params, :expires), Keyword.get(params, :expires_in)} do
      {nil, nil} -> {:ok, nil}
      {expires, nil} -> {:ok, expires}
      {nil, seconds} when is_integer(seconds) and is_integer(created) -> {:ok, created + seconds}
      {nil, _seconds} -> malformed_params(:expires_in_without_created)
      {_expires, _seconds} -> malformed_params(:expires_conflict)
    end
  end

  defp expand_alg(nil, _signing_alg), do: {:ok, nil}

  defp expand_alg(true, signing_alg) when not is_nil(signing_alg),
    do: {:ok, Algorithms.to_iana(signing_alg)}

  defp expand_alg(iana, _signing_alg) when is_binary(iana), do: {:ok, iana}
  defp expand_alg(_alg, _signing_alg), do: malformed_params(:invalid_alg)

  defp malformed_params(detail),
    do: {:error, %Error{reason: :malformed_signature_input, detail: detail}}

  defp validate_params_keyword!(params) do
    unless Keyword.keyword?(params) do
      raise ArgumentError, "signature_base/3 params must be a keyword list"
    end
  end

  defp fetch_sf_types!(opts), do: opts |> Keyword.get(:sf_types, %{}) |> validate_sf_types!()

  defp validate_sf_types!(sf_types) when is_map(sf_types) do
    if Enum.all?(sf_types, fn {name, type} ->
         is_binary(name) and type in [:dictionary, :list, :item]
       end) do
      sf_types
    else
      raise ArgumentError,
            "sf_types must be a map of field-name strings to :dictionary, :list, or :item"
    end
  end

  defp validate_sf_types!(_sf_types) do
    raise ArgumentError,
          "sf_types must be a map of field-name strings to :dictionary, :list, or :item"
  end

  defp do_sign(alg, material, base) do
    case Algorithms.sign(alg, material, base) do
      {:ok, signature} -> {:ok, signature}
      {:error, :invalid_key} -> {:error, %Error{reason: :invalid_key, algorithm: alg}}
    end
  end

  defp serialize_signature_dict(label, signature) do
    case StructuredField.serialize_dictionary([{label, {:item, {:binary, signature}, []}}]) do
      {:ok, serialized} -> {:ok, serialized}
      {:error, reason} -> {:error, %Error{reason: :malformed_signature, detail: reason}}
    end
  end
end
