defmodule MessageSignatures.ECDSATest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Bitwise

  alias MessageSignatures.ECDSA

  test "raw_to_der |> der_to_raw round-trips including leading-zero r/s" do
    for {r, s} <-
          [
            {1, 1},
            {255, 256},
            {1 <<< 255, 1},
            {(1 <<< 256) - 1, (1 <<< 256) - 1}
          ] do
      raw = <<r::unsigned-big-integer-size(32)-unit(8), s::unsigned-big-integer-size(32)-unit(8)>>
      assert {:ok, der} = ECDSA.raw_to_der(raw, 32)
      assert ECDSA.der_to_raw(der, 32) == {:ok, raw}
    end
  end

  test "width-48 raw_to_der |> der_to_raw preserves leading-zero r/s and boundaries" do
    for {r, s} <-
          [
            {1, 1},
            {255, 256},
            {1 <<< 383, 1},
            {(1 <<< 384) - 1, (1 <<< 384) - 1}
          ] do
      raw = <<r::unsigned-big-integer-size(48)-unit(8), s::unsigned-big-integer-size(48)-unit(8)>>
      assert {:ok, der} = ECDSA.raw_to_der(raw, 48)
      assert ECDSA.der_to_raw(der, 48) == {:ok, raw}
    end
  end

  test "rejects wrong lengths and garbage DER" do
    assert ECDSA.raw_to_der(<<0::63*8>>, 32) == {:error, :invalid_signature_encoding}
    assert ECDSA.raw_to_der(<<0::65*8>>, 32) == {:error, :invalid_signature_encoding}
    assert ECDSA.der_to_raw(<<48, 6, 2, 1>>, 32) == {:error, :invalid_signature_encoding}
    assert ECDSA.der_to_raw("not der at all", 32) == {:error, :invalid_signature_encoding}
  end

  test "der_to_raw rejects r/s wider than the curve" do
    big = 1 <<< 300
    der = :public_key.der_encode(:"ECDSA-Sig-Value", {:"ECDSA-Sig-Value", big, 1})
    assert ECDSA.der_to_raw(der, 32) == {:error, :invalid_signature_encoding}
  end

  property "round-trip holds for arbitrary curve-width r/s" do
    check all(
            r <- integer(1..((1 <<< 256) - 1)),
            s <- integer(1..((1 <<< 256) - 1)),
            max_runs: 200
          ) do
      raw = <<r::unsigned-big-integer-size(32)-unit(8), s::unsigned-big-integer-size(32)-unit(8)>>
      assert {:ok, der} = ECDSA.raw_to_der(raw, 32)
      assert ECDSA.der_to_raw(der, 32) == {:ok, raw}
    end
  end

  test "real :public_key P-256 and P-384 signatures survive the conversion" do
    for {curve, digest, size} <- [
          {:secp256r1, :sha256, 32},
          {:secp384r1, :sha384, 48}
        ] do
      priv = :public_key.generate_key({:namedCurve, curve})
      der = :public_key.sign("payload", digest, priv)

      assert {:ok, raw} = ECDSA.der_to_raw(der, size)
      assert byte_size(raw) == size * 2
      assert {:ok, der2} = ECDSA.raw_to_der(raw, size)

      {:ECPrivateKey, _vsn, _priv_bytes, params, pub, _attrs} = priv
      assert :public_key.verify("payload", digest, der2, {{:ECPoint, pub}, params})
    end
  end
end
