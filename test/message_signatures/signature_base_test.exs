defmodule MessageSignatures.SignatureBaseTest do
  use ExUnit.Case, async: true

  alias MessageSignatures.{Error, Message, SignatureBase, SignatureParams}

  defp message do
    Message.from_request(
      method: :post,
      url: "https://example.com/foo?param=Value&Pet=dog",
      headers: [
        {"host", "example.com"},
        {"date", "Tue, 20 Apr 2021 02:07:55 GMT"},
        {"content-type", "application/json"}
      ]
    )
  end

  test "builds the base byte-exactly" do
    {:ok, sp} =
      SignatureParams.new(
        ["@method", "@authority", "@path", "content-type"],
        created: 1_618_884_473,
        keyid: "test-key"
      )

    expected =
      Enum.join(
        [
          ~s("@method": POST),
          ~s("@authority": example.com),
          ~s("@path": /foo),
          ~s("content-type": application/json),
          ~s|"@signature-params": ("@method" "@authority" "@path" "content-type");created=1618884473;keyid="test-key"|
        ],
        "\n"
      )

    assert SignatureBase.build(message(), sp, []) == {:ok, expected}
  end

  test "repeated @query-param values become repeated lines under one identifier" do
    msg =
      Message.from_request(method: :get, url: "https://example.com/?tag=a&tag=b", headers: [])

    {:ok, sp} = SignatureParams.new([~s("@query-param";name="tag")], created: 1)

    assert {:ok, base} = SignatureBase.build(msg, sp, [])

    assert base ==
             Enum.join(
               [
                 ~s("@query-param";name="tag": a),
                 ~s("@query-param";name="tag": b),
                 ~s|"@signature-params": ("@query-param";name="tag");created=1|
               ],
               "\n"
             )
  end

  test "duplicate identifiers fail" do
    {:ok, sp} = SignatureParams.new(["@method", "@method"], created: 1)

    assert {:error, %Error{reason: :duplicate_component, component: ~s("@method")}} =
             SignatureBase.build(message(), sp, [])
  end

  test "unresolvable components propagate" do
    {:ok, sp} = SignatureParams.new(["x-missing"], created: 1)

    assert {:error, %Error{reason: :component_not_found}} =
             SignatureBase.build(message(), sp, [])
  end

  test "empty covered list still signs @signature-params alone (RFC B.2.1 shape)" do
    {:ok, sp} = SignatureParams.new([], created: 1_618_884_473, keyid: "k", nonce: "n")

    assert SignatureBase.build(message(), sp, []) ==
             {:ok, ~s|"@signature-params": ();created=1618884473;keyid="k";nonce="n"|}
  end
end
