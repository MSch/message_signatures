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

    test "repeated query params cannot be covered" do
      msg = req_msg("https://example.com/?tag=a&other=x&tag=b")

      assert {:error, %Error{reason: :component_not_found}} =
               value!(~s("@query-param";name="tag"), msg)
    end

    test "@query-param uses form decoding and RFC percent encoding" do
      msg =
        req_msg(
          "https://example.com/?na%6De=one%2ftwo&bar=with+plus+whitespace&fa%C3%A7ade%22%3A%20=something&symbol=~*"
        )

      assert value!(~s("@query-param";name="name"), msg) == {:ok, ["one%2Ftwo"]}

      assert value!(~s("@query-param";name="bar"), msg) ==
               {:ok, ["with%20plus%20whitespace"]}

      assert value!(~s("@query-param";name="fa%C3%A7ade%22%3A%20"), msg) ==
               {:ok, ["something"]}

      assert value!(~s("@query-param";name="symbol"), msg) == {:ok, ["%7E*"]}
    end

    test "@query-param rejects malformed percent encoding" do
      for query <- ["name=value%ZZ", "name=%FF"] do
        msg = req_msg("https://example.com/?#{query}")

        assert {:error, %Error{reason: :component_not_found}} =
                 value!(~s("@query-param";name="name"), msg)
      end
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

  describe "value/3 — field components" do
    alias MessageSignatures.{Component, Error, Message}

    defp field_msg(headers),
      do: Message.from_request(method: :get, url: "https://example.com/", headers: headers)

    defp fvalue!(identifier, msg, opts \\ []) do
      {:ok, component} = Component.parse(identifier)
      Component.value(component, msg, opts)
    end

    test "plain fields use canonicalized comma-joined values" do
      msg = field_msg([{"x-multi", " one "}, {"x-multi", "two"}])

      assert fvalue!("x-multi", msg) == {:ok, ["one, two"]}
      assert {:error, %Error{reason: :component_not_found}} = fvalue!("absent", msg)
    end

    test "req resolves plain fields against the bound request and keeps the original component" do
      request = field_msg([{"content-type", "application/json"}])
      response = Message.from_response(status: 200, headers: [], request: request)

      assert fvalue!(~s("content-type";req), response) == {:ok, ["application/json"]}

      assert {:error,
              %Error{
                reason: :component_not_found,
                component: ~s("missing";req)
              }} = fvalue!(~s("missing";req), response)
    end

    test "sf parameter re-serializes via the registered SF type" do
      msg = field_msg([{"priority", "u=3,   i"}])

      assert fvalue!(~s("priority";sf), msg) == {:ok, ["u=3, i"]}
    end

    test "sf caller types override the built-in field registry" do
      msg = field_msg([{"priority", "u=3, i"}])

      assert {:error, %Error{reason: :malformed_field_value}} =
               fvalue!(~s("priority";sf), msg, sf_types: %{"priority" => :list})
    end

    test "sf on an unregistered field needs :sf_types" do
      msg = field_msg([{"x-custom", "a=1"}])

      assert {:error, %Error{reason: :unknown_sf_type}} = fvalue!(~s("x-custom";sf), msg)

      assert fvalue!(~s("x-custom";sf), msg, sf_types: %{"x-custom" => :dictionary}) ==
               {:ok, ["a=1"]}
    end

    test "sf fails on values that do not parse as the declared type" do
      msg = field_msg([{"priority", "not }{ sf"}])

      assert {:error, %Error{reason: :malformed_field_value}} = fvalue!(~s("priority";sf), msg)
    end

    test "key parameter extracts a single dictionary member, re-serialized" do
      msg = field_msg([{"example-dict", " a=1,    b=2;x=1;y=2,   c=(a   b   c)"}])
      opts = [sf_types: %{"example-dict" => :dictionary}]

      assert fvalue!(~s("example-dict";key="a"), msg, opts) == {:ok, ["1"]}
      assert fvalue!(~s("example-dict";key="b"), msg, opts) == {:ok, ["2;x=1;y=2"]}
      assert fvalue!(~s("example-dict";key="c"), msg, opts) == {:ok, ["(a b c)"]}

      assert {:error, %Error{reason: :component_not_found}} =
               fvalue!(~s("example-dict";key="absent"), msg, opts)
    end

    test "key parses as a dictionary regardless of the registry" do
      msg = field_msg([{"x-dict", "a=1"}])

      assert fvalue!(~s("x-dict";key="a"), msg) == {:ok, ["1"]}
    end

    test "key reports malformed dictionary values" do
      msg = field_msg([{"x-dict", "not }{ sf"}])

      assert {:error, %Error{reason: :malformed_field_value}} =
               fvalue!(~s("x-dict";key="a"), msg)
    end

    test "bs parameter wraps each raw instance as a byte sequence" do
      msg = field_msg([{"x-thing", "value, with, lots"}, {"x-thing", "of, commas"}])

      assert fvalue!(~s("x-thing";bs), msg) ==
               {:ok, [":dmFsdWUsIHdpdGgsIGxvdHM=:, :b2YsIGNvbW1hcw==:"]}
    end
  end
end
