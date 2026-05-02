-- /etc/haproxy/auth_inject.lua

core.register_service("connect_injector", "tcp", function(applet)
    local sni    = applet:get_var("sess.sni")
    local src_ip = applet:get_var("sess.src_ip")

    if not sni or sni == "" then
        core.log(4, "connect_injector: no SNI var, aborting")
        applet:done()
        return
    end

    local safe_ip  = src_ip:gsub("%.", "-")
    local username = "pool-nflx_us-session-" .. safe_ip
    local password = "d4c3b2a1-0f9e-8d7c-6b5a-4e3d2c1b0a9f"
    local encoded  = core.base64enc(username .. ":" .. password)

    -- Connect to upstream proxy
    local upstream = core.tcp()
    local ok, err  = upstream:connect("proxy-us.cravenet.com", 7070)
    if not ok then
        core.log(4, "connect_injector: upstream connect failed: " .. tostring(err))
        applet:done()
        return
    end

    -- Send HTTP CONNECT
    local connect = string.format(
        "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: Basic %s\r\nConnection: keep-alive\r\n\r\n",
        sni, sni, encoded
    )
    upstream:send(connect)

    -- Read upstream proxy response until blank line
    local resp = ""
    while not resp:find("\r\n\r\n") do
        local chunk = upstream:receive(1)
        if not chunk then break end
        resp = resp .. chunk
    end

    if not resp:find("200") then
        core.log(4, "connect_injector: proxy rejected CONNECT: " .. resp)
        upstream:close()
        applet:done()
        return
    end

    core.log(4, "connect_injector: tunnel established for " .. sni)

    -- Forward all client data through the tunnel bidirectionally
    while true do
        local client_data = applet:receive(4096)
        if not client_data then break end
        local ok, err = upstream:send(client_data)
        if not ok then break end

        local upstream_data = upstream:receive(4096)
        if not upstream_data then break end
        applet:send(upstream_data)
    end

    applet:done()
end)

core.register_action("store_sni", { "tcp-req" }, function(txn)
    local sni    = txn.f:ssl_fc_sni()
    local src_ip = txn.f:src()
    txn:set_var("sess.sni",    sni    or "")
    txn:set_var("sess.src_ip", src_ip or "")
    core.log(4, "store_sni: sni=" .. tostring(sni) .. " src=" .. tostring(src_ip))
end)
