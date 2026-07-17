defmodule MessageSignatures.StructuredField do
  @moduledoc false
  # RFC 8941 Structured Fields serialization: all bare item types,
  # parameters, inner lists, lists, dictionaries. Seeded from
  # HTTPDigest.StructuredField (the scoped subset shipped in http_digest)
  # and widened: RFC 9421 needs inner lists with parameters
  # (Signature-Input), byte sequences (Signature), and generic
  # re-serialization for the `sf` component parameter.
  # RFC 9651 additions (Dates, Display Strings) are intentionally absent.

  @max_int 999_999_999_999_999

  @type bare_item ::
          {:integer, integer()}
          | {:decimal, float()}
          | {:string, String.t()}
          | {:token, String.t()}
          | {:binary, binary()}
          | {:boolean, boolean()}
  @type params :: [{String.t(), bare_item()}]
  @type item :: {:item, bare_item(), params()}
  @type inner_list :: {:inner_list, [item()], params()}
  @type member :: item() | inner_list()

  ## Serialization (RFC 8941 §4.1)

  @spec serialize_dictionary([{String.t(), member()}]) :: {:ok, String.t()} | {:error, atom()}
  def serialize_dictionary([]), do: {:error, :empty}

  def serialize_dictionary(members) when is_list(members) do
    map_join(members, ", ", fn
      {key, {:item, {:boolean, true}, params}} ->
        with :ok <- validate_key(key), {:ok, p} <- serialize_params(params), do: {:ok, key <> p}

      {key, member} ->
        with :ok <- validate_key(key),
             {:ok, m} <- serialize_member(member),
             do: {:ok, key <> "=" <> m}
    end)
  end

  @spec serialize_list([member()]) :: {:ok, String.t()} | {:error, atom()}
  def serialize_list([]), do: {:error, :empty}

  def serialize_list(members) when is_list(members),
    do: map_join(members, ", ", &serialize_member/1)

  @spec serialize_member(member()) :: {:ok, String.t()} | {:error, atom()}
  def serialize_member({:inner_list, _, _} = il), do: serialize_inner_list(il)
  def serialize_member({:item, _, _} = item), do: serialize_item(item)

  @spec serialize_inner_list(inner_list()) :: {:ok, String.t()} | {:error, atom()}
  def serialize_inner_list({:inner_list, items, params}) do
    with {:ok, inner} <- map_join(items, " ", &serialize_item/1),
         {:ok, p} <- serialize_params(params),
         do: {:ok, "(" <> inner <> ")" <> p}
  end

  @spec serialize_item(item()) :: {:ok, String.t()} | {:error, atom()}
  def serialize_item({:item, bare, params}) do
    with {:ok, b} <- serialize_bare_item(bare),
         {:ok, p} <- serialize_params(params),
         do: {:ok, b <> p}
  end

  defp serialize_params(params) do
    map_join(params, "", fn
      {key, {:boolean, true}} ->
        with :ok <- validate_key(key), do: {:ok, ";" <> key}

      {key, bare} ->
        with :ok <- validate_key(key),
             {:ok, b} <- serialize_bare_item(bare),
             do: {:ok, ";" <> key <> "=" <> b}
    end)
  end

  @doc false
  def serialize_bare_item({:integer, i}) when is_integer(i) and abs(i) <= @max_int,
    do: {:ok, Integer.to_string(i)}

  def serialize_bare_item({:integer, i}) when is_integer(i), do: {:error, :integer_out_of_range}

  def serialize_bare_item({:decimal, f}) when is_float(f) do
    rounded = round_half_even(abs(f) * 1000)
    int_part = div(rounded, 1000)
    frac = rounded |> rem(1000) |> Integer.to_string() |> String.pad_leading(3, "0")

    if byte_size(Integer.to_string(int_part)) > 12 do
      {:error, :decimal_out_of_range}
    else
      frac = String.trim_trailing(frac, "0")
      frac = if frac == "", do: "0", else: frac
      sign = if f < 0, do: "-", else: ""
      {:ok, sign <> Integer.to_string(int_part) <> "." <> frac}
    end
  end

  def serialize_bare_item({:string, s}) when is_binary(s) do
    if printable_ascii?(s) do
      escaped = s |> String.replace("\\", "\\\\") |> String.replace("\"", "\\\"")
      {:ok, "\"" <> escaped <> "\""}
    else
      {:error, :invalid_string}
    end
  end

  def serialize_bare_item({:token, t}) when is_binary(t) do
    if valid_token?(t), do: {:ok, t}, else: {:error, :invalid_token}
  end

  def serialize_bare_item({:binary, b}) when is_binary(b),
    do: {:ok, ":" <> Base.encode64(b) <> ":"}

  def serialize_bare_item({:boolean, true}), do: {:ok, "?1"}
  def serialize_bare_item({:boolean, false}), do: {:ok, "?0"}
  def serialize_bare_item(_), do: {:error, :unsupported_value}

  defp round_half_even(value) do
    whole = trunc(value)
    fraction = value - whole

    cond do
      fraction < 0.5 -> whole
      fraction > 0.5 -> whole + 1
      rem(whole, 2) == 0 -> whole
      true -> whole + 1
    end
  end

  defp map_join(enum, joiner, fun) do
    Enum.reduce_while(enum, {:ok, []}, fn el, {:ok, acc} ->
      case fun.(el) do
        {:ok, s} -> {:cont, {:ok, [s | acc]}}
        {:error, _} = e -> {:halt, e}
      end
    end)
    |> case do
      {:ok, parts} -> {:ok, parts |> Enum.reverse() |> Enum.join(joiner)}
      error -> error
    end
  end

  defp printable_ascii?(s), do: s |> :binary.bin_to_list() |> Enum.all?(&(&1 in 0x20..0x7E))

  @tchar_extra [?!, ?#, ?$, ?%, ?&, ?', ?*, ?+, ?-, ?., ?^, ?_, ?`, ?|, ?~, ?:, ?/]

  defp valid_token?(<<c, rest::binary>>) when c in ?A..?Z or c in ?a..?z or c == ?*,
    do: token_rest?(rest)

  defp valid_token?(_), do: false

  defp token_rest?(<<>>), do: true

  defp token_rest?(<<c, rest::binary>>)
       when c in ?A..?Z or c in ?a..?z or c in ?0..?9 or c in @tchar_extra,
       do: token_rest?(rest)

  defp token_rest?(_), do: false

  # Unchanged from HTTPDigest.StructuredField.
  defp validate_key(<<c, rest::binary>>) when c in ?a..?z or c == ?*, do: validate_key_rest(rest)
  defp validate_key(_), do: {:error, :invalid_key}

  defp validate_key_rest(<<>>), do: :ok

  defp validate_key_rest(<<c, rest::binary>>)
       when c in ?a..?z or c in ?0..?9 or c in [?_, ?-, ?., ?*],
       do: validate_key_rest(rest)

  defp validate_key_rest(_), do: {:error, :invalid_key}
end
