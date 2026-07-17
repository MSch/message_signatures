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

  describe "parse_item/1" do
    alias MessageSignatures.StructuredField, as: SF

    test "bare items round-trip" do
      assert SF.parse_item("42") == {:ok, {:item, {:integer, 42}, []}}
      assert SF.parse_item("-3.14") == {:ok, {:item, {:decimal, -3.14}, []}}

      assert SF.parse_item(~s("say \\"hi\\" \\\\ bye")) ==
               {:ok, {:item, {:string, ~s(say "hi" \\ bye)}, []}}

      assert SF.parse_item("*tok:en/1") == {:ok, {:item, {:token, "*tok:en/1"}, []}}
      assert SF.parse_item(":aGVsbG8=:") == {:ok, {:item, {:binary, "hello"}, []}}
      assert SF.parse_item("?1") == {:ok, {:item, {:boolean, true}, []}}
      assert SF.parse_item("?0") == {:ok, {:item, {:boolean, false}, []}}
    end

    test "item with parameters, order and bare-true preserved" do
      assert SF.parse_item(~s("@query-param";req;name="Pet")) ==
               {:ok,
                {:item, {:string, "@query-param"},
                 [{"req", {:boolean, true}}, {"name", {:string, "Pet"}}]}}
    end

    test "surrounding SP tolerated, anything else is not" do
      assert SF.parse_item("  42  ") == {:ok, {:item, {:integer, 42}, []}}
      assert SF.parse_item("42 x") == {:error, :malformed}
    end
  end

  describe "parse_dictionary/1" do
    alias MessageSignatures.StructuredField, as: SF

    test "Signature-Input-shaped dictionary" do
      input = ~s{sig1=("@method" "@path");created=1618884473;keyid="test-key"}

      assert SF.parse_dictionary(input) ==
               {:ok,
                [
                  {"sig1",
                   {:inner_list,
                    [{:item, {:string, "@method"}, []}, {:item, {:string, "@path"}, []}],
                    [{"created", {:integer, 1_618_884_473}}, {"keyid", {:string, "test-key"}}]}}
                ]}
    end

    test "bare keys are boolean-true items; params attach to them" do
      assert SF.parse_dictionary("a, b;p=1, c=9") ==
               {:ok,
                [
                  {"a", {:item, {:boolean, true}, []}},
                  {"b", {:item, {:boolean, true}, [{"p", {:integer, 1}}]}},
                  {"c", {:item, {:integer, 9}, []}}
                ]}
    end

    test "duplicate keys: last value wins, first position kept" do
      assert SF.parse_dictionary("a=1, b=2, a=3") ==
               {:ok, [{"a", {:item, {:integer, 3}, []}}, {"b", {:item, {:integer, 2}, []}}]}
    end

    test "empty input is an empty dictionary" do
      assert SF.parse_dictionary("") == {:ok, []}
      assert SF.parse_dictionary("   ") == {:ok, []}
    end

    test "malformed inputs fail" do
      for bad <- [
            "a=",
            "a=1,",
            ",a=1",
            "a=1 b=2",
            "A=1",
            "a=:!!!:",
            "a=:aGk",
            ~s(a="unterminated),
            "a=?2",
            "a=1;P=1",
            "a=(1 2",
            "a=9999999999999999",
            "a=1.5555",
            "a=1234567890123.0"
          ] do
        assert SF.parse_dictionary(bad) == {:error, :malformed}, "expected failure for: #{bad}"
      end
    end
  end

  describe "parse_list/1" do
    alias MessageSignatures.StructuredField, as: SF

    test "mixed members with inner lists" do
      assert SF.parse_list(~s{sugar, ("a" "b");q=1}) ==
               {:ok,
                [
                  {:item, {:token, "sugar"}, []},
                  {:inner_list, [{:item, {:string, "a"}, []}, {:item, {:string, "b"}, []}],
                   [{"q", {:integer, 1}}]}
                ]}
    end

    test "empty and malformed" do
      assert SF.parse_list("") == {:ok, []}
      assert SF.parse_list("a,") == {:error, :malformed}
    end
  end
end
