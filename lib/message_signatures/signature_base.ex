defmodule MessageSignatures.SignatureBase do
  @moduledoc """
  Builds the RFC 9421 §2.5 signature base — the exact byte string that is
  signed and verified. This string is THE interop debugging artifact;
  `MessageSignatures.signature_base/3` exposes it publicly.
  """

  alias MessageSignatures.{Component, Error, Message, SignatureParams}

  @spec build(Message.t(), SignatureParams.t(), keyword()) ::
          {:ok, String.t()} | {:error, Error.t()}
  def build(%Message{} = message, %SignatureParams{} = sp, opts) do
    identifiers = Enum.map(sp.components, &Component.serialize/1)

    with :ok <- check_duplicates(sp.components),
         {:ok, lines} <- component_lines(sp.components, identifiers, message, opts),
         {:ok, params_value} <- SignatureParams.serialize(sp) do
      {:ok, Enum.join(lines ++ [~s("@signature-params": ) <> params_value], "\n")}
    end
  end

  defp check_duplicates(components) do
    Enum.reduce_while(components, MapSet.new(), fn component, seen ->
      identity = {component.name, Enum.sort(component.params)}

      if MapSet.member?(seen, identity) do
        {:halt,
         {:error, %Error{reason: :duplicate_component, component: Component.serialize(component)}}}
      else
        {:cont, MapSet.put(seen, identity)}
      end
    end)
    |> case do
      %MapSet{} -> :ok
      {:error, %Error{}} = error -> error
    end
  end

  defp component_lines(components, identifiers, message, opts) do
    components
    |> Enum.zip(identifiers)
    |> Enum.reduce_while({:ok, []}, fn {component, id}, {:ok, acc} ->
      case Component.value(component, message, opts) do
        {:ok, values} ->
          case validate_values(component, id, values) do
            :ok ->
              {:cont, {:ok, Enum.reduce(values, acc, fn v, a -> [id <> ": " <> v | a] end)}}

            {:error, %Error{}} = error ->
              {:halt, error}
          end

        {:error, _} = e ->
          {:halt, e}
      end
    end)
    |> case do
      {:ok, acc} -> {:ok, Enum.reverse(acc)}
      error -> error
    end
  end

  defp validate_values(component, identifier, values) do
    if Enum.all?(values, &valid_value?(component, &1)) do
      :ok
    else
      {:error, %Error{reason: :malformed_field_value, component: identifier}}
    end
  end

  defp valid_value?(%Component{name: "@" <> _}, value) do
    bytes = :binary.bin_to_list(value)

    Enum.all?(bytes, &(&1 in 0x20..0x7E)) and
      not starts_or_ends_with_whitespace?(bytes)
  end

  defp valid_value?(%Component{}, value) do
    value
    |> :binary.bin_to_list()
    |> Enum.all?(&(&1 == 0x09 or &1 in 0x20..0x7E))
  end

  defp starts_or_ends_with_whitespace?([]), do: false

  defp starts_or_ends_with_whitespace?(bytes) do
    hd(bytes) in [0x09, 0x20] or List.last(bytes) in [0x09, 0x20]
  end
end
