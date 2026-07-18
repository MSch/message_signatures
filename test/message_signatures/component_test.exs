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

  describe "value/3 — derived components" do
    alias MessageSignatures.{Component, Error, Message}

    defp req_msg(url) do
      Message.from_request(
        method: :post,
        url: url,
        headers: [{"content-type", "application/json"}]
      )
    end

    defp value!(identifier, msg) do
      {:ok, component} = Component.parse(identifier)
      Component.value(component, msg, [])
    end

    test "@method, @scheme, @authority, @target-uri" do
      msg = req_msg("https://Example.COM:443/foo?param=Value")
      assert value!("@method", msg) == {:ok, ["POST"]}
      assert value!("@scheme", msg) == {:ok, ["https"]}
      assert value!("@authority", msg) == {:ok, ["example.com"]}
      assert value!("@target-uri", msg) == {:ok, ["https://Example.COM/foo?param=Value"]}

      msg = req_msg("http://example.com:8080/")
      assert value!("@authority", msg) == {:ok, ["example.com:8080"]}
    end

    test "@path, @request-target, @query" do
      msg = req_msg("https://example.com/foo?param=Value&Pet=dog")
      assert value!("@path", msg) == {:ok, ["/foo"]}
      assert value!("@request-target", msg) == {:ok, ["/foo?param=Value&Pet=dog"]}
      assert value!("@query", msg) == {:ok, ["?param=Value&Pet=dog"]}

      msg = req_msg("https://example.com")
      assert value!("@path", msg) == {:ok, ["/"]}
      assert value!("@request-target", msg) == {:ok, ["/"]}
      assert value!("@query", msg) == {:ok, ["?"]}
    end

    test "@query-param decodes then strictly re-encodes" do
      msg = req_msg("https://example.com/path?param=value&foo=bar&baz=bat%2Dman&qux=")
      assert value!(~s("@query-param";name="baz"), msg) == {:ok, ["bat-man"]}
      assert value!(~s("@query-param";name="qux"), msg) == {:ok, [""]}
      assert value!(~s("@query-param";name="param"), msg) == {:ok, ["value"]}

      assert {:error, %Error{reason: :component_not_found}} =
               value!(~s("@query-param";name="absent"), msg)
    end

    test "repeated query params yield one value per occurrence, in order" do
      msg = req_msg("https://example.com/?tag=a&other=x&tag=b")
      assert value!(~s("@query-param";name="tag"), msg) == {:ok, ["a", "b"]}
    end

    test "@query-param strictly re-encodes reserved bytes and preserves plus" do
      msg = req_msg("https://example.com/?na%6De=one%2ftwo&name=three+four&name=space%20value")

      assert value!(~s("@query-param";name="name"), msg) ==
               {:ok, ["one%2Ftwo", "three%2Bfour", "space%20value"]}
    end

    test "@query-param rejects malformed percent encoding" do
      msg = req_msg("https://example.com/?name=value%ZZ")

      assert {:error, %Error{reason: :component_not_found}} =
               value!(~s("@query-param";name="name"), msg)
    end

    test "@authority brackets IPv6 hosts and keeps non-default ports outside" do
      msg = req_msg("https://[2001:db8::1]/")
      assert value!("@authority", msg) == {:ok, ["[2001:db8::1]"]}

      msg = req_msg("https://[2001:db8::1]:8443/")
      assert value!("@authority", msg) == {:ok, ["[2001:db8::1]:8443"]}
    end

    test "@status on responses; request-derived on requests only" do
      req = req_msg("https://example.com/")
      resp = Message.from_response(status: 503, headers: [], request: req)

      assert value!("@status", resp) == {:ok, ["503"]}
      assert {:error, %Error{reason: :component_not_found}} = value!("@status", req)
      assert {:error, %Error{reason: :component_not_found}} = value!("@method", resp)
    end

    test "req parameter resolves derived components against the bound request" do
      req = req_msg("https://example.com/foo?a=1")
      resp = Message.from_response(status: 200, headers: [], request: req)

      assert value!(~s("@method";req), resp) == {:ok, ["POST"]}

      orphan = Message.from_response(status: 200, headers: [])
      assert {:error, %Error{reason: :component_not_found}} = value!(~s("@method";req), orphan)
    end

    test "req query-param errors retain the original component" do
      req = req_msg("https://example.com/foo?a=1")
      resp = Message.from_response(status: 200, headers: [], request: req)

      assert {:error,
              %Error{
                reason: :component_not_found,
                component: ~s("@query-param";name="missing";req)
              }} = value!(~s("@query-param";name="missing";req), resp)
    end
  end
end
