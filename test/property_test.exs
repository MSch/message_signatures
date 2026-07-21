defmodule MessageSignatures.PropertyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias MessageSignatures.Message

  @secret :crypto.strong_rand_bytes(64)
  @ed_keys :crypto.generate_key(:eddsa, :ed25519)

  defp header_name, do: string([?a..?z], min_length: 1, max_length: 12) |> map(&("x-" <> &1))

  defp header_value do
    string([?a..?z, ?A..?Z, ?0..?9, ?\s, ?,, ?;, ?=], max_length: 24)
  end

  defp message_gen(min_headers \\ 0) do
    gen all(
          method <- member_of([:get, :post, :put, :delete]),
          path_segs <- list_of(string([?a..?z], min_length: 1, max_length: 8), max_length: 3),
          query <- one_of([constant(nil), string([?a..?z, ?=, ?&], max_length: 20)]),
          headers <-
            uniq_list_of({header_name(), header_value()},
              uniq_fun: &elem(&1, 0),
              min_length: min_headers,
              max_length: 5
            )
        ) do
      url =
        "https://example.com/" <>
          Enum.join(path_segs, "/") <> if(query in [nil, ""], do: "", else: "?" <> query)

      Message.from_request(method: method, url: url, headers: headers)
    end
  end

  defp covered_gen(%Message{headers: headers}) do
    derived = [
      "@method",
      "@target-uri",
      "@authority",
      "@scheme",
      "@request-target",
      "@path",
      "@query"
    ]

    fields = Enum.map(headers, &elem(&1, 0))

    gen all(subset <- list_of(member_of(derived ++ fields), min_length: 1, max_length: 6)) do
      Enum.uniq(subset)
    end
  end

  defp key_gen do
    {pub, priv} = @ed_keys

    member_of([
      {{:hmac_sha256, @secret}, {:hmac_sha256, @secret}},
      {{:ed25519, priv}, {:ed25519, pub}}
    ])
  end

  property "sign -> attach -> verify round-trips" do
    check all(
            message <- message_gen(),
            covered <- covered_gen(message),
            {sign_key, verify_key} <- key_gen(),
            max_runs: 100
          ) do
      {:ok, headers} =
        MessageSignatures.sign(message, key: sign_key, key_id: "prop", components: covered)

      signed = %{message | headers: message.headers ++ headers}
      resolver = fn "prop", _ctx -> {:ok, verify_key} end

      assert {:ok, result} =
               MessageSignatures.verify(signed,
                 key_resolver: resolver,
                 policy: [required_components: covered]
               )

      assert length(result.covered) == length(covered)
    end
  end

  property "tampering any covered header breaks verification" do
    check all(
            message <- message_gen(1),
            {sign_key, verify_key} <- key_gen(),
            max_runs: 50
          ) do
      covered_fields = message.headers |> Enum.map(&elem(&1, 0)) |> Enum.take(2)
      covered = ["@method" | covered_fields]

      {:ok, headers} =
        MessageSignatures.sign(message, key: sign_key, key_id: "prop", components: covered)

      signed = %{message | headers: message.headers ++ headers}
      resolver = fn "prop", _ctx -> {:ok, verify_key} end
      [field | _] = covered_fields
      tampered_headers = List.keyreplace(signed.headers, field, 0, {field, "TAMPERED-VALUE"})
      tampered = %{signed | headers: tampered_headers}

      assert {:error, %MessageSignatures.Error{reason: :signature_mismatch}} =
               MessageSignatures.verify(tampered,
                 key_resolver: resolver,
                 policy: [required_components: []]
               )
    end
  end
end
