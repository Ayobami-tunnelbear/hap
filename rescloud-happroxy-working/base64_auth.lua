core.register_fetches("base64_auth", function(txn)
    local src_ip = txn.f:src()
    local username = "pool-nflx_us-session-" .. src_ip
    local auth_string = username .. ":d4c3b2a1-0f9e-8d7c-6b5a-4e3d2c1b0a9f"
    local b64 = core.encode_base64(auth_string)
    return "Basic " .. b64
end)
