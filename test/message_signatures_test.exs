defmodule MessageSignaturesTest do
  use ExUnit.Case, async: true

  alias MessageSignatures.Message

  @secret Base.decode64!(
            "uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ=="
          )

  defp request do
    Message.from_request(
      method: :post,
      url: "https://example.com/foo?param=Value&Pet=dog",
      headers: [
        {"date", "Tue, 20 Apr 2021 02:07:55 GMT"},
        {"content-type", "application/json"}
      ]
    )
  end

  describe "sign/2" do
    test "produces byte-exact headers for deterministic algorithms" do
      {:ok, headers} =
        MessageSignatures.sign(request(),
          key: {:hmac_sha256, @secret},
          key_id: "test-shared-secret",
          components: ["@authority"],
          params: [created: 1_618_884_473]
        )

      assert [{"signature-input", si}, {"signature", sig}] = headers
      assert si == ~s{sig1=("@authority");created=1618884473;keyid="test-shared-secret"}

      base =
        ~s|"@authority": example.com\n| <>
          ~s|"@signature-params": ("@authority");created=1618884473;keyid="test-shared-secret"|

      expected_mac = Base.encode64(:crypto.mac(:hmac, :sha256, @secret, base))
      assert sig == "sig1=:#{expected_mac}:"
    end

    test "labels, tags, expires_in and alg param" do
      {:ok, [{_, si}, {_, signature}]} =
        MessageSignatures.sign(request(),
          key: {:hmac_sha256, @secret},
          key_id: "k",
          label: "reqsig",
          components: ["@method"],
          params: [
            created: 1_000,
            expires_in: 300,
            nonce: "nonce",
            alg: true,
            tag: "app-v1"
          ]
        )

      assert si ==
               ~s{reqsig=("@method");created=1000;expires=1300;nonce="nonce";alg="hmac-sha256";keyid="k";tag="app-v1"}

      assert String.starts_with?(signature, "reqsig=:")
    end

    test "created defaults to now" do
      before = System.os_time(:second)

      {:ok, [{_, si}, _]} =
        MessageSignatures.sign(request(), key: {:hmac_sha256, @secret}, components: ["@method"])

      [created] = Regex.run(~r/created=(\d+)/, si, capture: :all_but_first)
      assert String.to_integer(created) in before..(before + 5)
    end

    test "default components per message kind" do
      {:ok, [{_, si}, _]} = MessageSignatures.sign(request(), key: {:hmac_sha256, @secret})
      assert si =~ ~s{("@method" "@target-uri")}

      resp = Message.from_response(status: 200, headers: [], request: request())
      {:ok, [{_, si_resp}, _]} = MessageSignatures.sign(resp, key: {:hmac_sha256, @secret})
      assert si_resp =~ ~s{("@status")}
    end

    test "signing errors propagate" do
      assert {:error, %MessageSignatures.Error{reason: :component_not_found}} =
               MessageSignatures.sign(request(),
                 key: {:hmac_sha256, @secret},
                 components: ["x-absent"]
               )

      assert {:error, %MessageSignatures.Error{reason: :invalid_key}} =
               MessageSignatures.sign(request(),
                 key: {:ed25519, "short"},
                 components: ["@method"]
               )
    end

    test "rejects malformed labels and maps unknown algorithms" do
      assert {:error, %MessageSignatures.Error{reason: :malformed_signature_input}} =
               MessageSignatures.sign(request(), key: {:hmac_sha256, @secret}, label: "Bad")

      assert {:error, %MessageSignatures.Error{reason: :unknown_algorithm, algorithm: :unknown}} =
               MessageSignatures.sign(request(), key: {:unknown, @secret})
    end

    test "raises for invalid caller options and missing keys" do
      assert_raise ArgumentError, fn ->
        MessageSignatures.sign(request(), key: {:hmac_sha256, @secret}, unknown: true)
      end

      assert_raise ArgumentError, fn ->
        MessageSignatures.sign(request(), components: ["@method"])
      end
    end

    test "does not reinterpret explicit false options as defaults" do
      for option <- [
            label: false,
            components: false,
            components: [123],
            params: false,
            params: [1],
            key_id: false
          ] do
        assert {:error, %MessageSignatures.Error{reason: :malformed_signature_input}} =
                 MessageSignatures.sign(
                   request(),
                   [key: {:hmac_sha256, @secret}, components: ["@method"], params: [created: 1]]
                   |> Keyword.merge([option])
                 )
      end
    end

    test "raises a caller error for invalid sf_types" do
      assert_raise ArgumentError, ~r/sf_types must be a map/, fn ->
        MessageSignatures.sign(request(),
          key: {:hmac_sha256, @secret},
          components: [~s("content-type";sf)],
          sf_types: nil
        )
      end
    end
  end

  describe "signature_base/3" do
    test "exposes the base for debugging" do
      assert {:ok, base} =
               MessageSignatures.signature_base(request(), ["@method", "@path"],
                 created: 1_618_884_473,
                 keyid: "test-key"
               )

      assert base ==
               Enum.join(
                 [
                   ~s|"@method": POST|,
                   ~s|"@path": /foo|,
                   ~s|"@signature-params": ("@method" "@path");created=1618884473;keyid="test-key"|
                 ],
                 "\n"
               )
    end

    test "requires an IANA string when embedding alg" do
      assert {:ok, base} =
               MessageSignatures.signature_base(request(), ["@method"],
                 created: 1,
                 alg: "hmac-sha256"
               )

      assert base =~ ~s{;alg="hmac-sha256"}
    end

    test "returns malformed input when expires_in has no created value" do
      assert {:error,
              %MessageSignatures.Error{
                reason: :malformed_signature_input,
                detail: :expires_in_without_created
              }} =
               MessageSignatures.signature_base(request(), ["@method"],
                 created: false,
                 expires_in: 30
               )
    end

    test "raises a caller error for invalid sf_types" do
      assert_raise ArgumentError, ~r/sf_types must be a map/, fn ->
        MessageSignatures.signature_base(request(), [~s("content-type";sf)],
          created: 1,
          sf_types: nil
        )
      end
    end

    test "validates the public argument shapes" do
      assert_raise ArgumentError, ~r/params must be a keyword list/, fn ->
        MessageSignatures.signature_base(request(), ["@method"], false)
      end

      assert {:error, %MessageSignatures.Error{reason: :malformed_signature_input}} =
               MessageSignatures.signature_base(request(), [123], created: 1)
    end
  end
end
