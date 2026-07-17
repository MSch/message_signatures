defmodule MessageSignatures.ErrorTest do
  use ExUnit.Case, async: true

  test "carries reason and context fields" do
    e = %MessageSignatures.Error{reason: :missing_required_component, component: "content-digest"}
    assert e.reason == :missing_required_component
    assert e.component == "content-digest"
    assert e.label == nil
  end

  test "is raisable with a readable message" do
    e = %MessageSignatures.Error{reason: :signature_mismatch, label: "sig1"}
    assert Exception.message(e) =~ "signature_mismatch"
    assert Exception.message(e) =~ "sig1"
    assert Exception.message(%MessageSignatures.Error{reason: :expired}) =~ "expired"
  end
end
