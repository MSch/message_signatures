defmodule MessageSignatures.Component do
  @moduledoc """
  A covered-component identifier (RFC 9421 Section 2): an sf-string naming
  either a derived component or an HTTP field, plus optional parameters.

  Parameter order is preserved exactly as parsed because the signature base
  and `@signature-params` line must reproduce it byte-for-byte.
  """

  alias MessageSignatures.{Error, StructuredField}

  defstruct name: nil, params: []

  @type t :: %__MODULE__{name: String.t(), params: StructuredField.params()}

  @derived ~w(@method @target-uri @authority @scheme @request-target @path @query @query-param @status)
  @field_name_punctuation [?!, ?#, ?$, ?%, ?&, ?', ?*, ?+, ?-, ?., ?^, ?_, ?`, ?|, ?~]
  @param_types %{
    "sf" => :boolean_true,
    "key" => :string,
    "bs" => :boolean_true,
    "req" => :boolean_true,
    "name" => :string,
    "tr" => :boolean_true
  }

  @doc "All derived component names."
  @spec derived_names() :: [String.t()]
  def derived_names, do: @derived

  @spec parse(String.t()) :: {:ok, t()} | {:error, Error.t()}
  def parse(string) when is_binary(string) do
    sf_input = if String.starts_with?(string, "\""), do: string, else: inspect_quote(string)

    case StructuredField.parse_item(sf_input) do
      {:ok, item} -> from_item(item)
      {:error, :malformed} -> {:error, %Error{reason: :malformed_component, component: string}}
    end
  end

  # For bare inputs, only quote the component name. Parameters remain SF syntax.
  defp inspect_quote(string) do
    case String.split(string, ";", parts: 2) do
      [name] -> "\"" <> name <> "\""
      [name, params] -> "\"" <> name <> "\";" <> params
    end
  end

  @spec from_item(StructuredField.item()) :: {:ok, t()} | {:error, Error.t()}
  def from_item({:item, {:string, name}, params}) do
    component = %__MODULE__{name: String.downcase(name), params: params}

    case validate(component) do
      :ok -> {:ok, component}
      {:error, reason} -> {:error, %Error{reason: reason, component: serialize(component)}}
    end
  end

  def from_item(_other), do: {:error, %Error{reason: :malformed_component}}

  @spec to_item(t()) :: StructuredField.item()
  def to_item(%__MODULE__{name: name, params: params}), do: {:item, {:string, name}, params}

  @doc "Canonical identifier string as it appears in the signature base."
  @spec serialize(t()) :: String.t()
  def serialize(%__MODULE__{} = component) do
    {:ok, serialized} = StructuredField.serialize_item(to_item(component))
    serialized
  end

  @doc "The bare-item value of a parameter, or nil."
  @spec param(t(), String.t()) :: StructuredField.bare_item() | nil
  def param(%__MODULE__{params: params}, key) do
    case List.keyfind(params, key, 0) do
      {_key, value} -> value
      nil -> nil
    end
  end

  @doc "True when the `req` parameter is set."
  @spec req?(t()) :: boolean()
  def req?(component), do: param(component, "req") == {:boolean, true}

  @doc "The component without its `req` parameter."
  @spec strip_req(t()) :: t()
  def strip_req(%__MODULE__{params: params} = component),
    do: %{component | params: List.keydelete(params, "req", 0)}

  defp validate(%__MODULE__{name: name, params: params}) do
    cond do
      List.keymember?(params, "tr", 0) ->
        {:error, :unsupported_component_parameter}

      not params_well_typed?(params) ->
        {:error, :malformed_component}

      exclusive_params_clash?(params) ->
        {:error, :malformed_component}

      String.starts_with?(name, "@") ->
        validate_derived(name, params)

      not valid_field_name?(name) ->
        {:error, :malformed_component}

      true ->
        validate_field(params)
    end
  end

  defp params_well_typed?(params) do
    Enum.all?(params, fn {key, value} ->
      case {@param_types[key], value} do
        {:boolean_true, {:boolean, true}} -> true
        {:string, {:string, _}} -> true
        _ -> false
      end
    end)
  end

  defp exclusive_params_clash?(params) do
    has = fn key -> List.keymember?(params, key, 0) end
    (has.("bs") and (has.("sf") or has.("key"))) or (has.("sf") and has.("key"))
  end

  defp validate_derived(name, params) do
    keys = Enum.map(params, &elem(&1, 0))

    cond do
      name not in @derived -> {:error, :malformed_component}
      name == "@query-param" and "name" not in keys -> {:error, :malformed_component}
      name == "@query-param" -> allow_only(keys, ["name", "req"])
      name == "@status" -> allow_only(keys, [])
      true -> allow_only(keys, ["req"])
    end
  end

  defp validate_field(params),
    do: allow_only(Enum.map(params, &elem(&1, 0)), ["sf", "key", "bs", "req"])

  defp allow_only(keys, allowed) do
    if Enum.all?(keys, &(&1 in allowed)), do: :ok, else: {:error, :malformed_component}
  end

  defp valid_field_name?(<<c, rest::binary>>)
       when c in ?A..?Z or c in ?a..?z or c in ?0..?9 or c in @field_name_punctuation,
       do: valid_field_name_rest?(rest)

  defp valid_field_name?(_), do: false

  defp valid_field_name_rest?(<<>>), do: true

  defp valid_field_name_rest?(<<c, rest::binary>>)
       when c in ?A..?Z or c in ?a..?z or c in ?0..?9 or c in @field_name_punctuation,
       do: valid_field_name_rest?(rest)

  defp valid_field_name_rest?(_), do: false
end
