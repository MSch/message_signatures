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

    with :ok <- check_duplicates(identifiers),
         {:ok, lines} <- component_lines(sp.components, identifiers, message, opts),
         {:ok, params_value} <- SignatureParams.serialize(sp) do
      {:ok, Enum.join(lines ++ [~s("@signature-params": ) <> params_value], "\n")}
    end
  end

  defp check_duplicates(identifiers) do
    case identifiers -- Enum.uniq(identifiers) do
      [] -> :ok
      [dup | _] -> {:error, %Error{reason: :duplicate_component, component: dup}}
    end
  end

  defp component_lines(components, identifiers, message, opts) do
    components
    |> Enum.zip(identifiers)
    |> Enum.reduce_while({:ok, []}, fn {component, id}, {:ok, acc} ->
      case Component.value(component, message, opts) do
        {:ok, values} ->
          {:cont, {:ok, Enum.reduce(values, acc, fn v, a -> [id <> ": " <> v | a] end)}}

        {:error, _} = e ->
          {:halt, e}
      end
    end)
    |> case do
      {:ok, acc} -> {:ok, Enum.reverse(acc)}
      error -> error
    end
  end
end
