if Code.ensure_loaded?(Plug) do
  defmodule MessageSignatures.PlugTest do
    use ExUnit.Case, async: true

    import Plug.Conn
    import Plug.Test

    alias MessageSignatures.{Error, Message}

    defmodule Resolver do
      @behaviour MessageSignatures.KeyResolver

      @secret "message-signatures-plug-test-secret"

      def secret, do: @secret

      @impl true
      def resolve_verify_key("plug-key", _ctx),
        do: {:ok, {:hmac_sha256, @secret}}

      def resolve_verify_key(_, _), do: {:error, :unknown}
    end

    defp signed_conn(url, components, headers \\ [{"content-type", "application/json"}]) do
      message =
        Message.from_request(
          method: :post,
          url: url,
          headers: headers
        )

      {:ok, signature_headers} =
        MessageSignatures.sign(message,
          key: {:hmac_sha256, Resolver.secret()},
          key_id: "plug-key",
          components: components
        )

      %Plug.Conn{conn(:post, url) | req_headers: headers ++ signature_headers}
    end

    defp call(conn, opts \\ []) do
      opts = MessageSignatures.Plug.init(Keyword.merge([key_resolver: Resolver], opts))
      MessageSignatures.Plug.call(conn, opts)
    end

    test "verifies an IPv6 request with a non-default port and query" do
      url = "https://[2001:db8::1]:8443/inbox?one=1&two=2"

      conn =
        url
        |> signed_conn(["@method", "@target-uri", "@authority", "content-type"])
        |> call(policy: [required_components: ["@method", "@target-uri", "@authority"]])

      refute conn.halted
      assert %MessageSignatures.VerifyResult{key_id: "plug-key"} = conn.assigns.message_signature
    end

    test "verifies requests with default ports elided" do
      for url <- ["http://example.com:80/inbox", "https://example.com:443/inbox"] do
        conn =
          url
          |> signed_conn(["@method", "@target-uri"])
          |> call()

        assert %MessageSignatures.VerifyResult{key_id: "plug-key"} =
                 conn.assigns.message_signature
      end
    end

    test "verifies a request with percent-escaped path and query" do
      url = "https://example.com/a%2Fb/%7Euser?name=one%2Ftwo&value=%25"

      conn =
        url
        |> signed_conn(["@method", "@target-uri", "@request-target"])
        |> call(policy: [required_components: ["@method", "@target-uri", "@request-target"]])

      assert %MessageSignatures.VerifyResult{key_id: "plug-key"} = conn.assigns.message_signature
    end

    test "verifies a request with duplicate covered header instances in order" do
      headers = [{"x-example", "first"}, {"x-example", "second"}]

      conn =
        "https://example.com/inbox"
        |> signed_conn(["@method", "@target-uri", "x-example"], headers)
        |> call(policy: [required_components: ["@method", "@target-uri", "x-example"]])

      assert %MessageSignatures.VerifyResult{key_id: "plug-key"} = conn.assigns.message_signature
    end

    test "halts 401 when a signature is missing" do
      conn = call(conn(:get, "/"))

      assert conn.halted
      assert conn.status == 401
    end

    test "halts 400 when signature headers are malformed" do
      conn =
        conn(:get, "http://www.example.com/")
        |> put_req_header("signature-input", "not }{ valid")
        |> put_req_header("signature", "sig1=:aGk=:")
        |> call()

      assert conn.halted
      assert conn.status == 400
    end

    test "forwards the exact verification error to on_failure" do
      expected = %Error{reason: :missing_signature, detail: "signature-input"}

      handler = fn conn, error ->
        send(self(), {:verification_failed, error})
        conn |> Plug.Conn.send_resp(418, Atom.to_string(error.reason)) |> Plug.Conn.halt()
      end

      conn = call(conn(:get, "/"), on_failure: handler)

      assert_received {:verification_failed, ^expected}
      assert conn.halted
      assert conn.status == 418
      assert conn.resp_body == "missing_signature"
    end

    test "init rejects missing and invalid configuration" do
      assert_raise ArgumentError, ~r/requires :key_resolver/, fn ->
        MessageSignatures.Plug.init([])
      end

      assert_raise ArgumentError, ~r/:on_failure must be an arity-2 function/, fn ->
        MessageSignatures.Plug.init(key_resolver: Resolver, on_failure: :invalid)
      end

      assert_raise ArgumentError, fn ->
        MessageSignatures.Plug.init(key_resolver: Resolver, unexpected: true)
      end

      assert_raise ArgumentError, ~r/:key_resolver module :invalid/, fn ->
        call(conn(:get, "/"), key_resolver: :invalid)
      end
    end
  end
end
