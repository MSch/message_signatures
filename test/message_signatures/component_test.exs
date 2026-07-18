defmodule MessageSignatures.ComponentTest do
  use ExUnit.Case, async: true

  alias MessageSignatures.{Component, Error}

  describe "parse/1" do
    test "accepts bare and sf-quoted names" do
      assert {:ok, %Component{name: "@method", params: []}} = Component.parse("@method")
      assert {:ok, %Component{name: "@method", params: []}} = Component.parse(~s("@method"))

      assert {:ok, %Component{name: "content-digest", params: []}} =
               Component.parse("Content-Digest")
    end

    test "parses parameters preserving order" do
      assert {:ok, %Component{name: "@query-param", params: [{"name", {:string, "Pet"}}]}} =
               Component.parse(~s("@query-param";name="Pet"))

      assert {:ok, %Component{name: "example-dict", params: [{"key", {:string, "a"}}]}} =
               Component.parse(~s("example-dict";key="a"))

      assert {:ok, %Component{name: "example-header", params: [{"bs", {:boolean, true}}]}} =
               Component.parse(~s("example-header";bs))
    end

    test "accepts unquoted parameterized names" do
      assert {:ok, %Component{name: "@method", params: [{"req", {:boolean, true}}]}} =
               Component.parse("@method;req")

      assert {:ok, %Component{name: "content-digest", params: [{"key", {:string, "a"}}]}} =
               Component.parse(~s(content-digest;key="a"))
    end

    test "req parameter on request components" do
      assert {:ok, %Component{name: "@method", params: [{"req", {:boolean, true}}]}} =
               Component.parse(~s("@method";req))
    end

    test "rejects trailers explicitly" do
      assert {:error,
              %Error{
                reason: :unsupported_component_parameter,
                component: ~s("example-trailer";tr)
              }} = Component.parse(~s("example-trailer";tr))
    end

    test "rejects invalid identifiers" do
      for bad <- [
            "@not-a-derived-component",
            ~s("@method";sf),
            ~s("@method";key="a"),
            ~s("@method";name="x"),
            ~s("@query-param"),
            ~s("content-digest";name="x"),
            ~s("content-digest";sf;key="a"),
            ~s("content-digest";bs;sf),
            ~s("content-digest";bs;key="a"),
            ~s("content-digest";unknown),
            ~s("content-digest";key=1),
            ~s("@status";req),
            "not valid sf }{"
          ] do
        assert {:error, %Error{reason: reason}} = Component.parse(bad)

        assert reason in [:malformed_component, :unsupported_component_parameter],
               "expected rejection for #{bad}, got #{reason}"
      end
    end
  end

  describe "serialize/1" do
    test "round-trips to canonical sf-string form" do
      {:ok, component} = Component.parse(~s("@query-param";name="Pet"))
      assert Component.serialize(component) == ~s("@query-param";name="Pet")

      {:ok, component} = Component.parse("@method")
      assert Component.serialize(component) == ~s("@method")
    end
  end
end
