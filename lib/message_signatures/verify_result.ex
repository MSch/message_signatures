defmodule MessageSignatures.VerifyResult do
  @moduledoc """
  A successful verification: which signature verified, under which key and
  algorithm, and what it covered.
  """

  defstruct [:label, :key_id, :algorithm, :covered, :created, :expires, :nonce, :tag]

  @type t :: %__MODULE__{
          label: String.t(),
          key_id: String.t() | nil,
          algorithm: atom(),
          covered: [String.t()],
          created: DateTime.t() | nil,
          expires: DateTime.t() | nil,
          nonce: String.t() | nil,
          tag: String.t() | nil
        }
end
