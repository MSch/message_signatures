defmodule MessageSignatures.MessageTest do
  use ExUnit.Case, async: true

  alias MessageSignatures.Message

  describe "from_request/1" do
    test "normalizes atom methods and header names, parses URL" do
      msg =
        Message.from_request(
          method: :post,
          url: "https://Example.COM/foo?param=Value&Pet=dog",
          headers: [{"Content-Type", "application/json"}, {"X-OWS", "  padded  "}]
        )

      assert msg.kind == :request
      assert msg.method == "POST"
      assert msg.uri.host == "Example.COM"
      assert [{"content-type", "application/json"}, {"x-ows", "  padded  "}] = msg.headers
    end

    test "preserves the case of string methods" do
      msg = Message.from_request(method: "get", url: "https://example.com/")

      assert msg.method == "get"

      custom = Message.from_request(method: "pRoPfInD", url: "https://example.com/")
      assert custom.method == "pRoPfInD"
    end

    test "rejects atoms outside the conventional shorthand set" do
      for method <- [:GET, :GeT, :propfind] do
        assert_raise MessageSignatures.Error, ~r/invalid_message/, fn ->
          Message.from_request(method: method, url: "https://example.com/")
        end
      end
    end

    test "raises on relative URLs and missing method" do
      assert_raise MessageSignatures.Error, ~r/invalid_message/, fn ->
        Message.from_request(method: :get, url: "/foo")
      end

      assert_raise MessageSignatures.Error, ~r/invalid_message/, fn ->
        Message.from_request(url: "https://example.com/")
      end
    end
  end

  describe "from_response/1" do
    test "carries status and the originating request" do
      req = Message.from_request(method: :get, url: "https://example.com/")
      resp = Message.from_response(status: 200, headers: [{"Date", "x"}], request: req)

      assert resp.kind == :response
      assert resp.status == 200
      assert resp.request == req
      assert resp.headers == [{"date", "x"}]
    end

    test "raises without an integer status" do
      assert_raise MessageSignatures.Error, ~r/invalid_message/, fn ->
        Message.from_response(headers: [])
      end
    end

    test "accepts HTTP response status boundaries" do
      assert Message.from_response(status: 100).status == 100
      assert Message.from_response(status: 599).status == 599
    end

    for status <- [99, 600] do
      test "rejects out-of-range response status #{status}" do
        error =
          assert_raise MessageSignatures.Error, fn ->
            Message.from_response(status: unquote(status))
          end

        assert error.reason == :invalid_message
      end
    end
  end

  describe "field_value/2" do
    test "strips per-instance whitespace and joins multiple instances with comma-space" do
      msg =
        Message.from_request(
          method: :get,
          url: "https://example.com/",
          headers: [
            {"X-Multi", "  one  "},
            {"other", "x"},
            {"x-multi", "two"}
          ]
        )

      assert Message.field_value(msg, "x-multi") == {:ok, "one, two"}
      assert Message.field_instances(msg, "x-multi") == ["one", "two"]
      assert Message.field_value(msg, "absent") == :error
    end

    test "strips mixed leading and trailing SP and HTAB" do
      msg =
        Message.from_request(
          method: :get,
          url: "https://example.com/",
          headers: [{"x-mixed-ows", " \t padded \t "}]
        )

      assert Message.field_value(msg, "x-mixed-ows") == {:ok, "padded"}
    end

    test "collapses obs-fold line folding to a single space" do
      msg =
        Message.from_request(
          method: :get,
          url: "https://example.com/",
          headers: [{"x-folded", "line one\r\n    line two"}]
        )

      assert Message.field_value(msg, "x-folded") == {:ok, "line one line two"}
    end

    test "empty field values are preserved as empty strings" do
      msg =
        Message.from_request(
          method: :get,
          url: "https://example.com/",
          headers: [{"x-empty", ""}]
        )

      assert Message.field_value(msg, "x-empty") == {:ok, ""}
    end
  end
end
