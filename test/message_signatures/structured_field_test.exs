defmodule MessageSignatures.StructuredFieldTest do
  use ExUnit.Case, async: true

  alias MessageSignatures.StructuredField, as: SF

  describe "serialize_item/1" do
    test "bare item types" do
      assert SF.serialize_item({:item, {:integer, 42}, []}) == {:ok, "42"}

      assert SF.serialize_item({:item, {:integer, -999_999_999_999_999}, []}) ==
               {:ok, "-999999999999999"}

      assert SF.serialize_item({:item, {:integer, 1_000_000_000_000_000}, []}) ==
               {:error, :integer_out_of_range}

      assert SF.serialize_item({:item, {:decimal, 1.5}, []}) == {:ok, "1.5"}
      assert SF.serialize_item({:item, {:decimal, 1.0}, []}) == {:ok, "1.0"}
      assert SF.serialize_item({:item, {:decimal, 1.0625}, []}) == {:ok, "1.062"}
      assert SF.serialize_item({:item, {:decimal, -3.1415}, []}) == {:ok, "-3.142"}

      assert SF.serialize_item({:item, {:string, "hello world"}, []}) ==
               {:ok, ~s("hello world")}

      assert SF.serialize_item({:item, {:string, ~s(say "hi" \\ bye)}, []}) ==
               {:ok, ~s("say \\"hi\\" \\\\ bye")}

      assert SF.serialize_item({:item, {:string, "héllo"}, []}) == {:error, :invalid_string}
      assert SF.serialize_item({:item, {:token, "*foo123/456"}, []}) == {:ok, "*foo123/456"}
      assert SF.serialize_item({:item, {:token, "1abc"}, []}) == {:error, :invalid_token}
      assert SF.serialize_item({:item, {:binary, "hello"}, []}) == {:ok, ":aGVsbG8=:"}
      assert SF.serialize_item({:item, {:boolean, true}, []}) == {:ok, "?1"}
      assert SF.serialize_item({:item, {:boolean, false}, []}) == {:ok, "?0"}
    end

    test "parameters serialize in order; boolean true params are bare keys" do
      item =
        {:item, {:string, "@method"}, [{"req", {:boolean, true}}, {"name", {:string, "Pet"}}]}

      assert SF.serialize_item(item) == {:ok, ~s("@method";req;name="Pet")}

      assert SF.serialize_item({:item, {:integer, 1}, [{"BAD", {:boolean, true}}]}) ==
               {:error, :invalid_key}
    end
  end

  describe "serialize_inner_list/1" do
    test "items joined by single space, params attached" do
      il =
        {:inner_list,
         [
           {:item, {:string, "@method"}, []},
           {:item, {:string, "@query-param"}, [{"name", {:string, "Pet"}}]}
         ], [{"created", {:integer, 1_618_884_473}}, {"keyid", {:string, "test-key"}}]}

      assert SF.serialize_inner_list(il) ==
               {:ok,
                ~s{("@method" "@query-param";name="Pet");created=1618884473;keyid="test-key"}}
    end

    test "empty inner list" do
      assert SF.serialize_inner_list({:inner_list, [], [{"created", {:integer, 1}}]}) ==
               {:ok, "();created=1"}
    end
  end

  describe "serialize_dictionary/1" do
    test "Signature-shaped dictionary of byte sequences" do
      assert SF.serialize_dictionary([{"sig1", {:item, {:binary, "hi"}, []}}]) ==
               {:ok, "sig1=:aGk=:"}
    end

    test "boolean true members serialize as bare keys with params" do
      assert SF.serialize_dictionary([
               {"a", {:item, {:boolean, true}, []}},
               {"b", {:item, {:boolean, true}, [{"p", {:integer, 1}}]}},
               {"c", {:item, {:integer, 9}, []}}
             ]) == {:ok, "a, b;p=1, c=9"}
    end

    test "empty dictionary is an error (omit the header instead)" do
      assert SF.serialize_dictionary([]) == {:error, :empty}
    end
  end

  describe "serialize_list/1" do
    test "mixed members" do
      assert SF.serialize_list([
               {:item, {:token, "sugar"}, []},
               {:inner_list, [{:item, {:token, "a"}, []}, {:item, {:token, "b"}, []}], []}
             ]) == {:ok, "sugar, (a b)"}
    end
  end
end
