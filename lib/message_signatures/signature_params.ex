defmodule MessageSignatures.SignatureParams do
  @moduledoc """
  The covered components + signature parameters of one signature: the value
  of a `Signature-Input` dictionary member, and (identically serialized)
  the value of the `@signature-params` base line.

  On verify, this struct is built from the parsed wire form: component order,
  parameter order, and unknown parameter bare values survive the round trip
  (RFC 9421 Section 2.5). Serialization uses canonical Structured Fields
  encoding; unrecoverable source spelling is not retained.
  """

  alias MessageSignatures.{Component, Error, StructuredField}

  defstruct components: [], params: []

  @type member :: Component.item() | {:inner_list, [Component.item()], Component.params()}
  @type t :: %__MODULE__{components: [Component.t()], params: Component.params()}

  @known_params %{
    "created" => :integer,
    "expires" => :integer,
    "nonce" => :string,
    "alg" => :string,
    "keyid" => :string,
    "tag" => :string
  }

  @spec new([String.t()], keyword()) :: {:ok, t()} | {:error, Error.t()}
  def new(component_strings, params_kw) do
    with {:ok, components} <- parse_components(component_strings),
         {:ok, params} <- build_params(params_kw) do
      {:ok, %__MODULE__{components: components, params: params}}
    end
  end

  defp parse_components(strings) do
    strings
    |> Enum.reduce_while({:ok, []}, fn string, {:ok, acc} ->
      case Component.parse(string) do
        {:ok, component} -> {:cont, {:ok, [component | acc]}}
        {:error, _} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, components} -> {:ok, Enum.reverse(components)}
      error -> error
    end
  end

  defp build_params(params_kw) do
    params_kw
    |> Enum.reduce_while({:ok, []}, fn {key, value}, {:ok, acc} ->
      key = to_string(key)

      case {Map.get(@known_params, key), value} do
        {:integer, integer} when is_integer(integer) ->
          {:cont, {:ok, [{key, {:integer, integer}} | acc]}}

        {:string, string} when is_binary(string) ->
          {:cont, {:ok, [{key, {:string, string}} | acc]}}

        {nil, bare_item} ->
          case StructuredField.serialize_bare_item(bare_item) do
            {:ok, _} -> {:cont, {:ok, [{key, bare_item} | acc]}}
            {:error, _} -> {:halt, {:error, %Error{reason: :malformed_signature_input}}}
          end

        _ ->
          {:halt, {:error, %Error{reason: :malformed_signature_input, detail: {key, value}}}}
      end
    end)
    |> case do
      {:ok, params} -> {:ok, Enum.reverse(params)}
      error -> error
    end
  end

  @spec from_member(member()) :: {:ok, t()} | {:error, Error.t()}
  def from_member({:inner_list, items, params}) when is_list(items) and is_list(params) do
    with :ok <- validate_wire_params(params),
         {:ok, components} <- components_from_items(items) do
      {:ok, %__MODULE__{components: components, params: params}}
    end
  end

  def from_member(_other), do: {:error, %Error{reason: :malformed_signature_input}}

  defp components_from_items(items) do
    items
    |> Enum.reduce_while({:ok, []}, fn item, {:ok, acc} ->
      case Component.from_item(item) do
        {:ok, component} ->
          {:cont, {:ok, [component | acc]}}

        {:error, %Error{reason: :unsupported_component_parameter} = error} ->
          {:halt, {:error, error}}

        {:error, %Error{} = error} ->
          {:halt, {:error, %{error | reason: :malformed_signature_input}}}
      end
    end)
    |> case do
      {:ok, components} -> {:ok, Enum.reverse(components)}
      error -> error
    end
  end

  defp validate_wire_params(params) do
    if Enum.all?(params, &valid_wire_param?/1) do
      :ok
    else
      {:error, %Error{reason: :malformed_signature_input}}
    end
  end

  defp valid_wire_param?({key, value}) when is_binary(key) do
    case {Map.get(@known_params, key), value} do
      {:integer, {:integer, _} = bare_item} -> valid_bare_item?(bare_item)
      {:string, {:string, _} = bare_item} -> valid_bare_item?(bare_item)
      {nil, bare_item} -> valid_bare_item?(bare_item)
      _ -> false
    end
  end

  defp valid_wire_param?(_), do: false

  defp valid_bare_item?(bare_item) do
    match?({:ok, _}, StructuredField.serialize_bare_item(bare_item))
  end

  @spec serialize(t()) :: {:ok, String.t()} | {:error, Error.t()}
  def serialize(%__MODULE__{components: components, params: params}) do
    inner_list = {:inner_list, Enum.map(components, &Component.to_item/1), params}

    case StructuredField.serialize_inner_list(inner_list) do
      {:ok, serialized} -> {:ok, serialized}
      {:error, reason} -> {:error, %Error{reason: :malformed_signature_input, detail: reason}}
    end
  end

  for {name, type} <- @known_params do
    @doc "The `#{name}` parameter value, or nil."
    def unquote(String.to_atom(name))(%__MODULE__{params: params}) do
      case List.keyfind(params, unquote(name), 0) do
        {_key, {unquote(type), value}} -> value
        _ -> nil
      end
    end
  end
end
