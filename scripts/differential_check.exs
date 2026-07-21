# Signs randomized messages with MessageSignatures and asks the Python
# pyauth/http-message-signatures reference to verify them. Run manually:
#
#   mix run scripts/differential_check.exs
#
# Requires uv on PATH. This script deliberately uses a JSONL temp file because
# Elixir 1.18.3's System.cmd/3 does not support the planned :input option.

defmodule DifferentialCheck do
  alias MessageSignatures.Message

  @runs 50
  @seed {21, 2_026, 50}
  @key_id "diff-key"
  @components ["@method", "@authority", "@path", "@query", "date", "content-type", "x-run"]
  @methods ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
  @paths ["/alpha", "/catalog/blue", "/search", "/v1/items"]
  @queries ["a=1&pet=dog", "q=blue+sky&sort=asc", "tag=one&tag=two", "page=2&filter=active"]

  def run do
    :rand.seed(:exsplus, @seed)

    secret = :crypto.strong_rand_bytes(64)
    created = System.os_time(:second)
    cases = for index <- 1..@runs, do: build_case(index, secret, created)
    input = Enum.map_join(cases, "\n", &Jason.encode!/1) <> "\n"

    case with_jsonl_file(input, &run_python/1) do
      {:ok, output} -> process_results(cases, output)
      {:error, reason} -> fail(reason)
    end
  end

  defp build_case(index, secret, created) do
    method = random_choice(@methods)
    path = random_choice(@paths)
    query = random_choice(@queries)
    url = "https://example.com#{path}-#{index}?#{query}&n=#{index}"

    headers = [
      {"date", "Tue, 20 Apr 2021 02:07:55 GMT"},
      {"content-type", "application/json"},
      {"x-run", Integer.to_string(index)}
    ]

    components = random_components()
    message = Message.from_request(method: method, url: url, headers: headers)

    {:ok, signed_headers} =
      MessageSignatures.sign(message,
        key: {:hmac_sha256, secret},
        key_id: @key_id,
        components: components,
        params: [created: created]
      )

    {:ok, signature_base} =
      MessageSignatures.signature_base(message, components, created: created, keyid: @key_id)

    %{
      "index" => index,
      "method" => method,
      "url" => url,
      "headers" => Enum.map(headers ++ signed_headers, &Tuple.to_list/1),
      "alg" => "hmac-sha256",
      "key_b64" => Base.encode64(secret),
      "key_id" => @key_id,
      "components" => components,
      "signature_base" => signature_base
    }
  end

  defp random_components do
    count = :rand.uniform(4) + 1

    @components
    |> Enum.map(&{:rand.uniform(), &1})
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.take(count)
    |> Enum.map(&elem(&1, 1))
  end

  defp random_choice(values), do: Enum.at(values, :rand.uniform(length(values)) - 1)

  defp with_jsonl_file(input, fun) do
    path = temporary_jsonl_path()

    try do
      with :ok <- File.write(path, input), do: fun.(path)
    after
      File.rm(path)
    end
  end

  defp temporary_jsonl_path do
    suffix = Base.url_encode64(:crypto.strong_rand_bytes(18), padding: false)
    Path.join(System.tmp_dir!(), "message-signatures-differential-#{suffix}.jsonl")
  end

  defp run_python(path) do
    {output, status} =
      System.cmd("uv", ["run", "--quiet", "scripts/differential_check.py", path],
        stderr_to_stdout: true
      )

    if status == 0 do
      {:ok, output}
    else
      {:error, "Python reference exited with status #{status}:\n#{output}"}
    end
  rescue
    error in ErlangError ->
      {:error, "Unable to start uv: #{Exception.message(error)}"}
  end

  defp process_results(cases, output) do
    with {:ok, results} <- decode_results(output),
         :ok <- validate_result_count(cases, results),
         :ok <- validate_results(results) do
      failures = Enum.zip(cases, results) |> Enum.reject(&agreed?/1)
      agreed = length(cases) - length(failures)

      IO.puts("#{agreed}/#{length(cases)} agreed (seed=#{inspect(@seed)})")

      if failures == [] do
        :ok
      else
        Enum.each(failures, &print_disagreement/1)
        System.halt(1)
      end
    else
      {:error, reason} -> fail(reason)
    end
  end

  defp decode_results(output) do
    output
    |> output_lines()
    |> Enum.reduce_while({:ok, []}, fn line, {:ok, results} ->
      case Jason.decode(line) do
        {:ok, result} ->
          {:cont, {:ok, [result | results]}}

        {:error, error} ->
          {:halt, {:error, "Invalid JSON from Python: #{inspect(error)}\n#{output}"}}
      end
    end)
    |> case do
      {:ok, results} -> {:ok, Enum.reverse(results)}
      {:error, _reason} = error -> error
    end
  end

  defp output_lines(output) do
    lines = String.split(output, "\n")

    case List.last(lines) do
      "" -> List.delete_at(lines, -1)
      _other -> lines
    end
  end

  defp validate_result_count(cases, results) when length(cases) == length(results), do: :ok

  defp validate_result_count(cases, results) do
    {:error,
     "Python result count mismatch: expected #{length(cases)}, received #{length(results)}"}
  end

  defp validate_results(results) do
    if Enum.all?(results, &match?(%{"ok" => ok} when is_boolean(ok), &1)) do
      :ok
    else
      {:error, "Python returned a result without a boolean ok field: #{inspect(results)}"}
    end
  end

  defp agreed?({_case, %{"ok" => true}}), do: true
  defp agreed?(_case_and_result), do: false

  defp print_disagreement({case_, result}) do
    IO.puts("\nDISAGREEMENT - turn this into a fixture:")
    IO.puts("case: #{Jason.encode!(case_)}")
    IO.puts("python_result: #{Jason.encode!(result)}")
  end

  defp fail(reason) do
    IO.puts(:stderr, "DIFFERENTIAL CHECK FAILED: #{reason}")
    System.halt(1)
  end
end

DifferentialCheck.run()
