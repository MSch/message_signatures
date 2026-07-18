defmodule MessageSignatures.SignatureParamsTest do
  use ExUnit.Case, async: true

  alias MessageSignatures.{Error, SignatureParams, StructuredField}

  test "new/2 builds ordered params and serializes canonically" do
    assert {:ok, sp} =
             SignatureParams.new(
               ["@method", ~s("@query-param";name="Pet")],
               created: 1_618_884_473,
               keyid: "test-key"
             )

    assert SignatureParams.created(sp) == 1_618_884_473
    assert SignatureParams.keyid(sp) == "test-key"
    assert SignatureParams.expires(sp) == nil

    assert SignatureParams.serialize(sp) ==
             {:ok, ~s{("@method" "@query-param";name="Pet");created=1618884473;keyid="test-key"}}
  end

  test "new/2 rejects bad components and ill-typed params" do
    assert {:error, %Error{reason: :malformed_component}} =
             SignatureParams.new(["@bogus"], created: 1)

    assert {:error, %Error{reason: :malformed_signature_input}} =
             SignatureParams.new(["@method"], created: "not-an-int")
  end

  test "new/2 preserves unknown bare-item parameters" do
    assert {:ok, sp} =
             SignatureParams.new(
               ["@method"],
               created: 1,
               custom: {:boolean, true},
               x: {:string, "y"}
             )

    assert sp.params ==
             [
               {"created", {:integer, 1}},
               {"custom", {:boolean, true}},
               {"x", {:string, "y"}}
             ]

    assert SignatureParams.serialize(sp) ==
             {:ok, ~s{("@method");created=1;custom;x="y"}}
  end

  test "new/2 rejects invalid unknown bare-item parameters" do
    assert {:error, %Error{reason: :malformed_signature_input}} =
             SignatureParams.new(["@method"], custom: {:invalid, 1})
  end

  test "all getters return their known parameter values" do
    assert {:ok, sp} =
             SignatureParams.new(
               ["@method"],
               created: 1,
               expires: 2,
               nonce: "nonce",
               alg: "ed25519",
               keyid: "key",
               tag: "tag"
             )

    assert SignatureParams.created(sp) == 1
    assert SignatureParams.expires(sp) == 2
    assert SignatureParams.nonce(sp) == "nonce"
    assert SignatureParams.alg(sp) == "ed25519"
    assert SignatureParams.keyid(sp) == "key"
    assert SignatureParams.tag(sp) == "tag"
  end

  test "getters return nil when their parameters are absent" do
    assert {:ok, sp} = SignatureParams.new(["@method"], [])

    assert SignatureParams.created(sp) == nil
    assert SignatureParams.expires(sp) == nil
    assert SignatureParams.nonce(sp) == nil
    assert SignatureParams.alg(sp) == nil
    assert SignatureParams.keyid(sp) == nil
    assert SignatureParams.tag(sp) == nil
  end

  test "from_member/1 preserves canonical parameter order and values" do
    wire = ~s{("@status" "content-digest");keyid="k";created=1618884473;custom=?1;x="y"}
    canonical = ~s{("@status" "content-digest");keyid="k";created=1618884473;custom;x="y"}
    {:ok, [{"sig1", member}]} = StructuredField.parse_dictionary("sig1=" <> wire)

    assert {:ok, sp} = SignatureParams.from_member(member)
    assert SignatureParams.keyid(sp) == "k"
    assert SignatureParams.created(sp) == 1_618_884_473
    assert SignatureParams.serialize(sp) == {:ok, canonical}
  end

  test "from_member/1 rejects wrong shapes" do
    {:ok, [{"sig1", not_inner_list}]} = StructuredField.parse_dictionary("sig1=42")

    assert {:error, %Error{reason: :malformed_signature_input}} =
             SignatureParams.from_member(not_inner_list)

    {:ok, [{"sig1", bad_created}]} =
      StructuredField.parse_dictionary(~s{sig1=("@method");created="soon"})

    assert {:error, %Error{reason: :malformed_signature_input}} =
             SignatureParams.from_member(bad_created)

    {:ok, [{"sig1", non_string_component}]} = StructuredField.parse_dictionary("sig1=(42)")

    assert {:error, %Error{reason: :malformed_signature_input}} =
             SignatureParams.from_member(non_string_component)
  end

  test "from_member/1 rejects invalid unknown parameter values" do
    assert {:error, %Error{reason: :malformed_signature_input}} =
             SignatureParams.from_member({:inner_list, [], [{"custom", {:invalid, 1}}]})
  end

  test "from_member/1 rejects non-list items in tagged inner lists" do
    assert {:error, %Error{reason: :malformed_signature_input}} =
             SignatureParams.from_member({:inner_list, :not_a_list, []})
  end

  test "from_member/1 rejects non-list params in tagged inner lists" do
    assert {:error, %Error{reason: :malformed_signature_input}} =
             SignatureParams.from_member({:inner_list, [], :not_a_list})
  end

  test "from_member/1 rejects malformed parameter entries in tagged inner lists" do
    assert {:error, %Error{reason: :malformed_signature_input}} =
             SignatureParams.from_member({:inner_list, [], [:not_a_param]})
  end

  test "from_member/1 keeps trailer component errors explicit" do
    {:ok, [{"sig1", member}]} = StructuredField.parse_dictionary(~s{sig1=("content-digest";tr)})

    assert {:error, %Error{reason: :unsupported_component_parameter}} =
             SignatureParams.from_member(member)
  end

  test "serialize/1 maps StructuredField errors to Error structs" do
    sp = %SignatureParams{
      components: [],
      params: [{"created", {:integer, 1_000_000_000_000_000}}]
    }

    assert {:error, %Error{reason: :malformed_signature_input, detail: :integer_out_of_range}} =
             SignatureParams.serialize(sp)
  end
end
