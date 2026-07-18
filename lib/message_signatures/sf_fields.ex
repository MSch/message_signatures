defmodule MessageSignatures.SFFields do
  @moduledoc false

  @types %{
    "accept-ch" => :list,
    "cache-status" => :list,
    "client-cert" => :item,
    "client-cert-chain" => :list,
    "content-digest" => :dictionary,
    "priority" => :dictionary,
    "proxy-status" => :list,
    "repr-digest" => :dictionary,
    "signature" => :dictionary,
    "signature-input" => :dictionary,
    "want-content-digest" => :dictionary,
    "want-repr-digest" => :dictionary
  }

  @spec type(String.t(), map()) :: :dictionary | :list | :item | nil
  def type(name, overrides \\ %{}), do: Map.get(overrides, name) || Map.get(@types, name)
end
