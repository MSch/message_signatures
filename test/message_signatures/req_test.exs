if Code.ensure_loaded?(Req) do
  defmodule MessageSignatures.ReqTest do
    use ExUnit.Case, async: true

    alias MessageSignatures.{Error, Message}

    @secret :crypto.strong_rand_bytes(64)
    @body ~s({"hello": "world"})

    defp verifying_plug(conn) do
      {:ok, body, conn} = Plug.Conn.read_body(conn)

      message =
        Message.from_request(
          method: conn.method,
          url: conn_url(conn),
          headers: conn.req_headers
        )

      resolver = fn "req-key", _ctx -> {:ok, {:hmac_sha256, @secret}} end

      result =
        MessageSignatures.verify(message,
          key_resolver: resolver,
          policy: [required_components: ["@method", "@authority", "@path", "@query"]]
        )

      case result do
        {:ok, verify_result} ->
          {digest_ok, digest} = verify_digest(body, conn.req_headers)

          Plug.Conn.send_resp(
            conn,
            200,
            Enum.join(verify_result.covered, ",") <> "|#{digest_ok}|#{digest || "absent"}"
          )

        {:error, error} ->
          Plug.Conn.send_resp(conn, 401, Atom.to_string(error.reason))
      end
    end

    defp conn_url(conn) do
      %URI{
        scheme: Atom.to_string(conn.scheme),
        host: conn.host,
        port: conn.port,
        path: conn.request_path,
        query: empty_query_to_nil(conn.query_string)
      }
      |> URI.to_string()
    end

    defp empty_query_to_nil(""), do: nil
    defp empty_query_to_nil(query), do: query

    defp verify_digest(body, headers) do
      case List.keyfind(headers, "content-digest", 0) do
        {_, header} ->
          {match?({:ok, _}, apply(HTTPDigest, :verify_content, [body, header])), header}

        nil ->
          {:absent, nil}
      end
    end

    defp client(opts) do
      Req.new(base_url: "https://signature.example:8443", plug: &verifying_plug/1)
      |> MessageSignatures.Req.attach(
        Keyword.merge(
          [
            key: {:hmac_sha256, @secret},
            key_id: "req-key",
            components: ["@method", "@authority", "@path", "@query"]
          ],
          opts
        )
      )
    end

    if Code.ensure_loaded?(HTTPDigest) do
      test "signs a resolved relative request over the digest computed before it" do
        resp =
          client(
            components: [
              "@method",
              "@authority",
              "@path",
              "@query",
              "content-digest",
              "x-example"
            ]
          )
          |> Req.post!(
            url: "/webhook?attempt=1",
            headers: [{"x-example", "first"}, {"x-example", "second"}],
            body: @body
          )

        assert resp.status == 200
        assert resp.body =~ ~s("content-digest")
        assert resp.body =~ ~s("x-example")
        assert String.contains?(resp.body, "|true|")
      end

      test "forwards digest_algorithms to HTTPDigest.Req" do
        resp =
          client(
            components: ["@method", "@authority", "@path", "@query", "content-digest"],
            digest_algorithms: [:sha512]
          )
          |> Req.post!(url: "/webhook", body: @body)

        assert resp.status == 200
        assert String.contains?(resp.body, "|true|sha-512=")
      end
    end

    test "preserves Req 0.6 repeated request-header values in order" do
      request = Req.new(headers: [{"x-example", "first"}, {"x-example", "second"}])

      assert is_map(request.headers)
      assert Req.Request.get_header(request, "x-example") == ["first", "second"]
    end

    test "returns signing errors for legacy binary headers through the public adapter" do
      request =
        Req.new()
        |> MessageSignatures.Req.attach(
          key: {:hmac_sha256, @secret},
          key_id: "req-key",
          components: ["content-digest"]
        )
        |> Map.merge(%{
          method: :get,
          url: URI.parse("https://signature.example/legacy"),
          headers: [{"x-example", "first"}],
          current_request_steps: [:message_signatures_sign]
        })

      assert {:error, %Error{reason: :component_not_found, component: ~s("content-digest")}} =
               Req.request(request)
    end

    test "signs a bodyless request without a digest" do
      resp = client([]) |> Req.get!(url: "/ping")

      assert resp.status == 200
      assert String.ends_with?(resp.body, "|absent")
    end

    test "digest: false skips HTTPDigest.Req when it is available" do
      resp = client(digest: false) |> Req.post!(url: "/webhook", body: @body)

      assert resp.status == 200
      assert String.ends_with?(resp.body, "|absent")
    end

    test "returns signing errors through Req's error convention" do
      assert {:error, %Error{reason: :unknown_algorithm}} =
               client(key: {:unknown, @secret})
               |> Req.get(url: "/ping")
    end

    test "rejects unknown adapter options" do
      assert_raise ArgumentError, fn ->
        MessageSignatures.Req.attach(Req.new(), unexpected: true)
      end
    end

    test "attaches without HTTPDigest.Req in the production dependency set" do
      {output, 0} =
        System.cmd(
          "mix",
          [
            "run",
            "--no-start",
            "-e",
            "adapter = fn _request -> raise \"in-memory adapter invoked\" end; " <>
              "request = MessageSignatures.Req.attach(Req.new(adapter: adapter), " <>
              "key: {:hmac_sha256, \"secret\"}, " <>
              "components: [\"content-digest\"]); " <>
              "case Req.get(request, url: \"https://signature.example/webhook\") do " <>
              "{:error, %MessageSignatures.Error{reason: :component_not_found, " <>
              "component: \"\\\"content-digest\\\"\"}} -> IO.puts(\"content-digest-error\"); " <>
              "result -> raise \"unexpected Req result: \#{inspect(result)}\" end; " <>
              "IO.puts(to_string(Code.ensure_loaded?(HTTPDigest.Req)) <> \"|\" <> " <>
              "inspect(Keyword.keys(request.request_steps)))"
          ],
          cd: File.cwd!(),
          env: [{"MIX_ENV", "prod"}]
        )

      assert output =~ "content-digest-error"
      assert output =~ "false|"
      assert output =~ ":message_signatures_sign"
      refute output =~ ":http_digest"
    end
  end
end
