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

  describe "parse_signatures/1" do
    alias MessageSignatures.{Error, Message}

    defp signed_message(extra_headers) do
      Message.from_request(
        method: :get,
        url: "https://example.com/",
        headers: extra_headers
      )
    end

    test "parses labeled signatures in order" do
      msg =
        signed_message([
          {"signature-input",
           ~s{sig1=("@method");created=1;keyid="k1", sig2=("@path");created=2;tag="t2"}},
          {"signature", "sig2=:eW8=:, sig1=:aGk=:"}
        ])

      assert {:ok, [e1, e2]} = MessageSignatures.parse_signatures(msg)
      assert e1.label == "sig1"
      assert e1.signature == "hi"
      assert MessageSignatures.SignatureParams.keyid(e1.params) == "k1"
      assert e2.label == "sig2"
      assert e2.signature == "yo"
      assert MessageSignatures.SignatureParams.tag(e2.params) == "t2"
    end

    test "missing headers" do
      assert {:error, %Error{reason: :missing_signature}} =
               MessageSignatures.parse_signatures(signed_message([]))

      only_input =
        signed_message([{"signature-input", ~s{sig1=("@method");created=1}}])

      assert {:error, %Error{reason: :missing_signature}} =
               MessageSignatures.parse_signatures(only_input)
    end

    test "label mismatches and malformed values" do
      mismatched =
        signed_message([
          {"signature-input", ~s{sig1=("@method");created=1}},
          {"signature", "other=:aGk=:"}
        ])

      assert {:error, %Error{reason: :malformed_signature, label: "sig1"}} =
               MessageSignatures.parse_signatures(mismatched)

      bad_sig_type =
        signed_message([
          {"signature-input", ~s{sig1=("@method");created=1}},
          {"signature", "sig1=42"}
        ])

      assert {:error, %Error{reason: :malformed_signature}} =
               MessageSignatures.parse_signatures(bad_sig_type)

      bad_sig_params =
        signed_message([
          {"signature-input", ~s{sig1=("@method");created=1}},
          {"signature", "sig1=:aGk=:;foo"}
        ])

      assert {:error, %Error{reason: :malformed_signature, label: "sig1"}} =
               MessageSignatures.parse_signatures(bad_sig_params)

      bad_input =
        signed_message([
          {"signature-input", "sig1=42"},
          {"signature", "sig1=:aGk=:"}
        ])

      assert {:error, %Error{reason: :malformed_signature_input, label: "sig1"}} =
               MessageSignatures.parse_signatures(bad_input)

      unsupported_tr =
        signed_message([
          {"signature-input", ~s{sig1=("content-digest";tr)}},
          {"signature", "sig1=:aGk=:"}
        ])

      assert {:error,
              %Error{
                reason: :unsupported_component_parameter,
                label: "sig1",
                component: ~s("content-digest";tr)
              }} = MessageSignatures.parse_signatures(unsupported_tr)
    end

    test "distinguishes malformed Signature-Input and Signature dictionary wire" do
      malformed_input =
        signed_message([
          {"signature-input", "sig1=("},
          {"signature", "sig1=:aGk=:"}
        ])

      assert {:error, %Error{reason: :malformed_signature_input}} =
               MessageSignatures.parse_signatures(malformed_input)

      malformed_signature =
        signed_message([
          {"signature-input", ~s{sig1=("@method")}},
          {"signature", "sig1=:"}
        ])

      assert {:error, %Error{reason: :malformed_signature}} =
               MessageSignatures.parse_signatures(malformed_signature)
    end
  end

  describe "select/2" do
    alias MessageSignatures.{Error, SignatureParams}

    defp signature_entry(label, tag \\ nil) do
      params = if is_nil(tag), do: [created: 1], else: [created: 1, tag: tag]
      {:ok, signature_params} = SignatureParams.new(["@method"], params)
      %{label: label, params: signature_params, signature: "signature"}
    end

    test "selects by label" do
      first = signature_entry("sig1", "first")
      second = signature_entry("sig2", "second")

      assert {:ok, ^second} = MessageSignatures.select([first, second], label: "sig2")
    end

    test "selects a unique tag" do
      first = signature_entry("sig1", "first")
      second = signature_entry("sig2", "second")

      assert {:ok, ^second} = MessageSignatures.select([first, second], tag: "second")
    end

    test "selects the sole entry without an explicit selector" do
      entry = signature_entry("sig1")

      assert {:ok, ^entry} = MessageSignatures.select([entry], [])
    end

    test "returns structured errors for missing and ambiguous selections" do
      first = signature_entry("sig1", "same")
      second = signature_entry("sig2", "same")

      assert {:error, %Error{reason: :label_not_found, label: "missing"}} =
               MessageSignatures.select([first], label: "missing")

      assert {:error, %Error{reason: :missing_signature, detail: {:tag, "missing"}}} =
               MessageSignatures.select([first], tag: "missing")

      assert {:error, %Error{reason: :multiple_signatures, detail: {:tag, "same"}}} =
               MessageSignatures.select([first, second], tag: "same")

      assert {:error, %Error{reason: :missing_signature}} = MessageSignatures.select([], [])

      assert {:error, %Error{reason: :multiple_signatures}} =
               MessageSignatures.select([first, second], [])
    end
  end

  describe "VerifyResult" do
    test "exposes the verification result boundary" do
      created = DateTime.from_unix!(1)
      expires = DateTime.from_unix!(2)

      result = %MessageSignatures.VerifyResult{
        label: "sig1",
        key_id: "key-1",
        algorithm: :hmac_sha256,
        covered: ["@method", "@path"],
        created: created,
        expires: expires,
        nonce: "nonce-1",
        tag: "request"
      }

      assert %MessageSignatures.VerifyResult{
               label: "sig1",
               key_id: "key-1",
               algorithm: :hmac_sha256,
               covered: ["@method", "@path"],
               created: ^created,
               expires: ^expires,
               nonce: "nonce-1",
               tag: "request"
             } = result

      assert is_list(result.covered)
      assert Enum.all?(result.covered, &is_binary/1)
      assert is_struct(result.created, DateTime)
      assert is_struct(result.expires, DateTime)
    end
  end
end
