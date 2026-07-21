defmodule MessageSignatures.RFC9421VectorsTest do
  use ExUnit.Case, async: true

  import Bitwise

  alias MessageSignatures.{Key, Message, SignatureBase, VerifyResult}

  @keys_dir Path.expand("support/keys", __DIR__)
  @vectors_dir Path.expand("vectors/rfc9421", __DIR__)

  @request_body ~s({"hello": "world"})
  @response_body ~s({"message": "good dog"})

  defp digest_header(body),
    do: "sha-512=:" <> Base.encode64(:crypto.hash(:sha512, body)) <> ":"

  defp test_request do
    Message.from_request(
      method: :post,
      url: "https://example.com/foo?param=Value&Pet=dog",
      headers: [
        {"host", "example.com"},
        {"date", "Tue, 20 Apr 2021 02:07:55 GMT"},
        {"content-type", "application/json"},
        {"content-digest", digest_header(@request_body)},
        {"content-length", "18"}
      ]
    )
  end

  defp test_response do
    Message.from_response(
      status: 200,
      headers: [
        {"date", "Tue, 20 Apr 2021 02:07:56 GMT"},
        {"content-type", "application/json"},
        {"content-digest", digest_header(@response_body)},
        {"content-length", "23"}
      ],
      request: test_request()
    )
  end

  defp fixture(name), do: read_exact_fixture!(Path.join(@vectors_dir, name))

  defp read_exact_fixture!(path) do
    contents = File.read!(path)
    refute String.ends_with?(contents, "\n"), "#{path} must not end with a newline"
    contents
  end

  defp key(file, alg) do
    {:ok, pair} = Key.from_pem(File.read!(Path.join(@keys_dir, file)), alg)
    pair
  end

  defp shared_secret do
    {:hmac_sha256,
     @keys_dir
     |> Path.join("test-shared-secret.b64")
     |> read_exact_fixture!()
     |> Base.decode64!()}
  end

  defp with_signature_headers(message, fixture_name) do
    headers =
      fixture(fixture_name)
      |> String.split("\n", trim: true)
      |> Enum.map(fn line ->
        [name, value] = String.split(line, ": ", parts: 2)
        {String.downcase(name), value}
      end)

    %{message | headers: message.headers ++ headers}
  end

  defp vector_message(:request), do: test_request()
  defp vector_message(:response), do: test_response()

  defp vector_key(:shared, _alg), do: shared_secret()
  defp vector_key(file, alg), do: key(file, alg)

  @cases [
    %{id: "b2_1", message: :request, alg: :rsa_pss_sha512, key: "test-key-rsa-pss.pub.pem"},
    %{id: "b2_2", message: :request, alg: :rsa_pss_sha512, key: "test-key-rsa-pss.pub.pem"},
    %{id: "b2_3", message: :request, alg: :rsa_pss_sha512, key: "test-key-rsa-pss.pub.pem"},
    %{id: "b2_4", message: :response, alg: :ecdsa_p256_sha256, key: "test-key-ecc-p256.pub.pem"},
    %{id: "b2_5", message: :request, alg: :hmac_sha256, key: :shared},
    %{id: "b2_6", message: :request, alg: :ed25519, key: "test-key-ed25519.pub.pem"}
  ]

  # B.2.1 covers no message components: default required_components would
  # reject it, so the relaxation is explicit for all Appendix B examples.
  @relaxed [required_components: [], max_age: :infinity]

  for %{id: id} = case_ <- @cases do
    @tag vector: id
    test "#{id}: signature base is byte-exact and the signature verifies" do
      case_ = unquote(Macro.escape(case_))
      message = vector_message(case_.message)
      signed = with_signature_headers(message, "#{case_.id}.headers")

      {:ok, [entry]} = MessageSignatures.parse_signatures(signed)
      {:ok, base} = SignatureBase.build(signed, entry.params, [])
      assert base == fixture("#{case_.id}.base")

      key_pair = vector_key(case_.key, case_.alg)
      resolver = fn _key_id, _ctx -> {:ok, key_pair} end

      assert {:ok, %VerifyResult{algorithm: algorithm}} =
               MessageSignatures.verify(signed,
                 key_resolver: resolver,
                 policy: @relaxed,
                 now: 1_618_884_480
               )

      assert algorithm == case_.alg

      flipped =
        Regex.replace(
          ~r/:([A-Za-z0-9+\/=]+):/,
          elem(List.keyfind(signed.headers, "signature", 0), 1),
          fn _, b64 ->
            raw = Base.decode64!(b64)
            {head, <<last>>} = :erlang.split_binary(raw, byte_size(raw) - 1)
            ":" <> Base.encode64(head <> <<bxor(last, 1)>>) <> ":"
          end
        )

      tampered = %{
        signed
        | headers: List.keyreplace(signed.headers, "signature", 0, {"signature", flipped})
      }

      assert {:error, %MessageSignatures.Error{reason: :signature_mismatch}} =
               MessageSignatures.verify(tampered,
                 key_resolver: resolver,
                 policy: @relaxed,
                 now: 1_618_884_480
               )
    end
  end

  test "b2_5: deterministic hmac signing reproduces the RFC bytes" do
    {:ok, [entry]} =
      test_request()
      |> with_signature_headers("b2_5.headers")
      |> MessageSignatures.parse_signatures()

    covered = Enum.map(entry.params.components, &MessageSignatures.Component.serialize/1)

    {:ok, headers} =
      MessageSignatures.sign(test_request(),
        key: shared_secret(),
        key_id: "test-shared-secret",
        label: "sig-b25",
        components: covered,
        params: [created: 1_618_884_473]
      )

    expected =
      fixture("b2_5.headers")
      |> String.split("\n", trim: true)
      |> Enum.map(fn line ->
        [name, value] = String.split(line, ": ", parts: 2)
        {String.downcase(name), value}
      end)

    assert headers == expected
  end

  test "b2_6: deterministic ed25519 signing reproduces the RFC bytes" do
    {:ok, [entry]} =
      test_request()
      |> with_signature_headers("b2_6.headers")
      |> MessageSignatures.parse_signatures()

    covered = Enum.map(entry.params.components, &MessageSignatures.Component.serialize/1)

    {:ok, headers} =
      MessageSignatures.sign(test_request(),
        key: key("test-key-ed25519.priv.pem", :ed25519),
        key_id: "test-key-ed25519",
        label: "sig-b26",
        components: covered,
        params: [created: 1_618_884_473]
      )

    expected =
      fixture("b2_6.headers")
      |> String.split("\n", trim: true)
      |> Enum.map(fn line ->
        [name, value] = String.split(line, ": ", parts: 2)
        {String.downcase(name), value}
      end)

    assert headers == expected
  end
end
