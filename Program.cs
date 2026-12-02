using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.SignalR;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;

// =====================================================================
//  CONFIGURACIÓN
// =====================================================================
var builder = WebApplication.CreateBuilder(args);
QuestPDF.Settings.License = LicenseType.Community;

var connString = builder.Configuration.GetConnectionString("Neon")
    ?? throw new Exception("Falta la cadena de conexión 'Neon'");
var jwtKey = builder.Configuration["Jwt:Key"]
    ?? throw new Exception("Falta el secreto 'Jwt:Key'");

builder.Services.AddSignalR();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.MapInboundClaims = false;

        // Los WebSockets no pueden mandar encabezados: el token viaja en la URL solo para /hub
        o.Events = new JwtBearerEvents
        {
            OnMessageReceived = ctx =>
            {
                string? token = ctx.Request.Query["access_token"];
                if (!string.IsNullOrEmpty(token) && ctx.HttpContext.Request.Path.StartsWithSegments("/hub"))
                    ctx.Token = token;
                return Task.CompletedTask;
            }
        };

        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey)),
            NameClaimType = "name",
            RoleClaimType = "role",
            ClockSkew = TimeSpan.Zero
        };
    });
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();

// =====================================================================
//  PERMISOS POR ROL
//  ADMIN:       todo.
//  VENDEDOR:    ver catálogo y proveedores, registrar ventas (SALIDA).
//  ALMACENISTA: ver catálogo y proveedores, registrar entradas y ajustes, ver historial.
//  (Qué tipo de movimiento puede registrar cada uno se revisa dentro del endpoint.)
// =====================================================================
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path.Value ?? "";
    var method = ctx.Request.Method;

    bool esApi = path.StartsWith("/productos") || path.StartsWith("/categorias")
              || path.StartsWith("/proveedores") || path.StartsWith("/movimientos")
              || path.StartsWith("/reportes") || path.StartsWith("/db-test")
              || path.StartsWith("/usuarios");

    if (!esApi) { await next(); return; }

    if (ctx.User.Identity?.IsAuthenticated != true)
    {
        ctx.Response.StatusCode = 401;
        await ctx.Response.WriteAsJsonAsync(new { error = "Debes iniciar sesion." });
        return;
    }

    var rol = ctx.User.FindFirst("role")?.Value;

    if (rol == "ADMIN") { await next(); return; }

    bool verCatalogo = method == "GET" && (path.StartsWith("/productos")
                    || path.StartsWith("/categorias") || path.StartsWith("/proveedores"));
    bool registrarMov = method == "POST" && path == "/movimientos";
    bool verHistorial = method == "GET" && path.StartsWith("/movimientos");

    bool permitido = rol switch
    {
        "VENDEDOR"    => verCatalogo || registrarMov,
        "ALMACENISTA" => verCatalogo || registrarMov || verHistorial,
        _             => false
    };

    if (!permitido)
    {
        ctx.Response.StatusCode = 403;
        await ctx.Response.WriteAsJsonAsync(new { error = "No tienes permiso para esta accion." });
        return;
    }

    await next();
});

// =====================================================================
//  USUARIOS INICIALES (solo si la tabla está vacía)
// =====================================================================
await using (var connSeed = new NpgsqlConnection(connString))
{
    await connSeed.OpenAsync();
    await using var contar = new NpgsqlCommand("SELECT COUNT(*) FROM usuarios", connSeed);
    var totalUsuarios = (long)(await contar.ExecuteScalarAsync())!;

    if (totalUsuarios == 0)
    {
        var passAdmin = builder.Configuration["Seed:AdminPassword"]
            ?? throw new Exception("Falta el secreto 'Seed:AdminPassword'");
        var passVendedor = builder.Configuration["Seed:VendedorPassword"]
            ?? throw new Exception("Falta el secreto 'Seed:VendedorPassword'");

        const string sqlSeed = "INSERT INTO usuarios (correo, password_hash, rol) VALUES (@c, @h, @r)";

        await using var c1 = new NpgsqlCommand(sqlSeed, connSeed);
        c1.Parameters.AddWithValue("c", "admin@papeleria.com");
        c1.Parameters.AddWithValue("h", BCrypt.Net.BCrypt.HashPassword(passAdmin));
        c1.Parameters.AddWithValue("r", "ADMIN");
        await c1.ExecuteNonQueryAsync();

        await using var c2 = new NpgsqlCommand(sqlSeed, connSeed);
        c2.Parameters.AddWithValue("c", "vendedor@papeleria.com");
        c2.Parameters.AddWithValue("h", BCrypt.Net.BCrypt.HashPassword(passVendedor));
        c2.Parameters.AddWithValue("r", "VENDEDOR");
        await c2.ExecuteNonQueryAsync();
    }
}

const string SelectProductos = @"
    SELECT p.id_producto, p.codigo_barras, p.nombre, p.descripcion,
           c.nombre AS categoria, prov.nombre_empresa AS proveedor,
           p.precio_compra, p.precio_venta, p.stock_actual, p.stock_minimo
    FROM productos p
    LEFT JOIN categorias c ON p.id_categoria = c.id_categoria
    LEFT JOIN proveedores prov ON p.id_proveedor = prov.id_proveedor";

// =====================================================================
//  AUTENTICACIÓN
// =====================================================================
app.MapPost("/auth/login", async (LoginRequest l) =>
{
    if (string.IsNullOrWhiteSpace(l.Correo) || string.IsNullOrWhiteSpace(l.Password))
        return Results.BadRequest(new { error = "El correo y la contraseña son obligatorios." });

    var correo = l.Correo.Trim().ToLowerInvariant();

    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand(
        "SELECT id_usuario, password_hash, rol FROM usuarios WHERE correo = @c AND activo = TRUE", conn);
    cmd.Parameters.AddWithValue("c", correo);
    await using var r = await cmd.ExecuteReaderAsync();

    if (!await r.ReadAsync() || !BCrypt.Net.BCrypt.Verify(l.Password, r.GetString(1)))
        return Results.Json(new { error = "Correo o contraseña incorrectos." }, statusCode: 401);

    var rol = r.GetString(2);
    var claims = new[]
    {
        new Claim("sub", r.GetInt32(0).ToString()),
        new Claim("name", correo),
        new Claim("role", rol)
    };
    var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey));
    var jwt = new JwtSecurityToken(
        claims: claims,
        expires: DateTime.UtcNow.AddHours(4),
        signingCredentials: new SigningCredentials(key, SecurityAlgorithms.HmacSha256));

    return Results.Ok(new { token = new JwtSecurityTokenHandler().WriteToken(jwt), correo, rol });
});

app.MapGet("/auth/yo", (ClaimsPrincipal user) => Results.Ok(new
{
    correo = user.FindFirst("name")?.Value,
    rol = user.FindFirst("role")?.Value
})).RequireAuthorization();

app.MapGet("/db-test", async () =>
{
    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand("SELECT COUNT(*) FROM productos", conn);
    var total = await cmd.ExecuteScalarAsync();
    return Results.Ok(new { mensaje = "Conectado a Neon", productos = total });
});

// =====================================================================
//  USUARIOS (solo Admin, por el bloque de permisos)
// =====================================================================
app.MapPost("/usuarios", async (UsuarioNuevo u) =>
{
    var errores = ValidarUsuario(u);
    if (errores.Count > 0)
        return Results.BadRequest(new { errores });

    var correo = u.Correo!.Trim().ToLowerInvariant();
    var rol = u.Rol!.Trim().ToUpperInvariant();

    try
    {
        await using var conn = new NpgsqlConnection(connString);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "INSERT INTO usuarios (correo, password_hash, rol) VALUES (@c, @h, @r) RETURNING id_usuario", conn);
        cmd.Parameters.AddWithValue("c", correo);
        cmd.Parameters.AddWithValue("h", BCrypt.Net.BCrypt.HashPassword(u.Password));
        cmd.Parameters.AddWithValue("r", rol);
        var id = (int)(await cmd.ExecuteScalarAsync())!;
        return Results.Created($"/usuarios/{id}", new { idUsuario = id, correo, rol, mensaje = "Usuario creado" });
    }
    catch (PostgresException ex) when (ex.SqlState == "23505")
    {
        return Results.Conflict(new { error = "Ya existe un usuario con ese correo." });
    }
    catch (PostgresException ex) when (ex.SqlState == "23514")
    {
        return Results.Json(new { error = "La base de datos no acepta ese rol. Revisa el script ALTER TABLE en Neon." }, statusCode: 500);
    }
});

app.MapGet("/usuarios", async () =>
{
    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand(
        "SELECT id_usuario, correo, rol, activo, fecha_creacion FROM usuarios ORDER BY id_usuario", conn);
    await using var r = await cmd.ExecuteReaderAsync();

    var lista = new List<UsuarioVer>();
    while (await r.ReadAsync())
        lista.Add(new UsuarioVer(r.GetInt32(0), r.GetString(1), r.GetString(2), r.GetBoolean(3), r.GetDateTime(4)));
    return Results.Ok(lista);
});

app.MapDelete("/usuarios/{id:int}", async (int id, ClaimsPrincipal user) =>
{
    // Un Admin no puede borrar su propia cuenta (así siempre queda al menos un Admin)
    if (user.FindFirst("sub")?.Value == id.ToString())
        return Results.BadRequest(new { error = "No puedes eliminar tu propia cuenta." });

    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand("DELETE FROM usuarios WHERE id_usuario = @id", conn);
    cmd.Parameters.AddWithValue("id", id);

    if (await cmd.ExecuteNonQueryAsync() == 0)
        return Results.NotFound(new { error = $"No existe el usuario con id {id}" });
    return Results.Ok(new { mensaje = "Usuario eliminado" });
});

// =====================================================================
//  PRODUCTOS
// =====================================================================
app.MapGet("/productos", async () =>
{
    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand(SelectProductos + " ORDER BY p.id_producto", conn);
    await using var reader = await cmd.ExecuteReaderAsync();

    var lista = new List<Producto>();
    while (await reader.ReadAsync())
        lista.Add(LeerProducto(reader));
    return Results.Ok(lista);
});

app.MapGet("/productos/stock-bajo", async () =>
{
    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand(
        SelectProductos + " WHERE p.stock_actual <= p.stock_minimo ORDER BY p.id_producto", conn);
    await using var reader = await cmd.ExecuteReaderAsync();

    var lista = new List<Producto>();
    while (await reader.ReadAsync())
        lista.Add(LeerProducto(reader));
    return Results.Ok(lista);
});

app.MapGet("/productos/{id:int}", async (int id) =>
{
    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand(SelectProductos + " WHERE p.id_producto = @id", conn);
    cmd.Parameters.AddWithValue("id", id);
    await using var reader = await cmd.ExecuteReaderAsync();

    if (!await reader.ReadAsync())
        return Results.NotFound(new { error = $"No existe el producto con id {id}" });
    return Results.Ok(LeerProducto(reader));
});

app.MapPost("/productos", async (ProductoNuevo p, IHubContext<InventarioHub> hub) =>
{
    var errores = Validar(p);
    if (errores.Count > 0)
        return Results.BadRequest(new { errores });

    try
    {
        await using var conn = new NpgsqlConnection(connString);
        await conn.OpenAsync();

        const string sql = @"
            INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria,
                                   id_proveedor, precio_compra, precio_venta, stock_minimo)
            VALUES (@codigo, @nombre, @desc, @cat, @prov, @pc, @pv, @min)
            RETURNING id_producto";

        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("codigo", (object?)Nulo(p.CodigoBarras) ?? DBNull.Value);
        cmd.Parameters.AddWithValue("nombre", p.Nombre!.Trim());
        cmd.Parameters.AddWithValue("desc", (object?)p.Descripcion ?? DBNull.Value);
        cmd.Parameters.AddWithValue("cat", (object?)p.IdCategoria ?? DBNull.Value);
        cmd.Parameters.AddWithValue("prov", (object?)p.IdProveedor ?? DBNull.Value);
        cmd.Parameters.AddWithValue("pc", p.PrecioCompra);
        cmd.Parameters.AddWithValue("pv", p.PrecioVenta);
        cmd.Parameters.AddWithValue("min", p.StockMinimo);

        var id = (int)(await cmd.ExecuteScalarAsync())!;
        await Avisar(hub, $"Producto nuevo: {p.Nombre.Trim()}");
        return Results.Created($"/productos/{id}", new { idProducto = id, mensaje = "Producto creado" });
    }
    catch (PostgresException ex) when (ex.SqlState == "23505")
    {
        return Results.Conflict(new { error = "Ya existe un producto con ese código de barras." });
    }
    catch (PostgresException ex) when (ex.SqlState == "23503")
    {
        return Results.BadRequest(new { error = "La categoría o el proveedor indicado no existe." });
    }
});

app.MapPut("/productos/{id:int}", async (int id, ProductoNuevo p, IHubContext<InventarioHub> hub) =>
{
    var errores = Validar(p);
    if (errores.Count > 0)
        return Results.BadRequest(new { errores });

    try
    {
        await using var conn = new NpgsqlConnection(connString);
        await conn.OpenAsync();

        const string sql = @"
            UPDATE productos
            SET codigo_barras = @codigo, nombre = @nombre, descripcion = @desc,
                id_categoria = @cat, id_proveedor = @prov,
                precio_compra = @pc, precio_venta = @pv, stock_minimo = @min
            WHERE id_producto = @id";

        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("codigo", (object?)Nulo(p.CodigoBarras) ?? DBNull.Value);
        cmd.Parameters.AddWithValue("nombre", p.Nombre!.Trim());
        cmd.Parameters.AddWithValue("desc", (object?)p.Descripcion ?? DBNull.Value);
        cmd.Parameters.AddWithValue("cat", (object?)p.IdCategoria ?? DBNull.Value);
        cmd.Parameters.AddWithValue("prov", (object?)p.IdProveedor ?? DBNull.Value);
        cmd.Parameters.AddWithValue("pc", p.PrecioCompra);
        cmd.Parameters.AddWithValue("pv", p.PrecioVenta);
        cmd.Parameters.AddWithValue("min", p.StockMinimo);

        if (await cmd.ExecuteNonQueryAsync() == 0)
            return Results.NotFound(new { error = $"No existe el producto con id {id}" });

        await Avisar(hub, $"Producto actualizado: {p.Nombre.Trim()}");
        return Results.Ok(new { mensaje = "Producto actualizado" });
    }
    catch (PostgresException ex) when (ex.SqlState == "23505")
    {
        return Results.Conflict(new { error = "Ya existe otro producto con ese código de barras." });
    }
    catch (PostgresException ex) when (ex.SqlState == "23503")
    {
        return Results.BadRequest(new { error = "La categoría o el proveedor indicado no existe." });
    }
});

app.MapDelete("/productos/{id:int}", async (int id, IHubContext<InventarioHub> hub) =>
{
    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand("DELETE FROM productos WHERE id_producto = @id", conn);
    cmd.Parameters.AddWithValue("id", id);

    if (await cmd.ExecuteNonQueryAsync() == 0)
        return Results.NotFound(new { error = $"No existe el producto con id {id}" });

    await Avisar(hub, "Se eliminó un producto");
    return Results.Ok(new { mensaje = "Producto eliminado" });
});

// =====================================================================
//  MOVIMIENTOS DE INVENTARIO (el trigger de Neon actualiza el stock)
// =====================================================================
app.MapPost("/movimientos", async (MovimientoNuevo m, ClaimsPrincipal user, IHubContext<InventarioHub> hub) =>
{
    var errores = new List<string>();
    var tipo = m.TipoMovimiento?.Trim().ToUpperInvariant();

    if (tipo is not ("ENTRADA" or "SALIDA" or "AJUSTE"))
        errores.Add("El tipo de movimiento debe ser ENTRADA, SALIDA o AJUSTE.");
    if (m.IdProducto <= 0)
        errores.Add("El id del producto es obligatorio.");
    if (m.Cantidad <= 0 || m.Cantidad > 100000)
        errores.Add("La cantidad debe estar entre 1 y 100,000.");

    if (errores.Count > 0)
        return Results.BadRequest(new { errores });

    // Qué tipo de movimiento puede registrar cada rol
    var rolUsuario = user.FindFirst("role")?.Value;
    if (rolUsuario == "VENDEDOR" && tipo != "SALIDA")
        return Results.Json(new { error = "Un vendedor solo puede registrar ventas (SALIDA)." }, statusCode: 403);
    if (rolUsuario == "ALMACENISTA" && tipo == "SALIDA")
        return Results.Json(new { error = "Un almacenista solo puede registrar entradas y ajustes." }, statusCode: 403);

    try
    {
        await using var conn = new NpgsqlConnection(connString);
        await conn.OpenAsync();

        const string sql = @"
            INSERT INTO historial_inventario (id_producto, tipo_movimiento, cantidad, motivo)
            VALUES (@prod, @tipo, @cant, @motivo)
            RETURNING id_movimiento";

        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("prod", m.IdProducto);
        cmd.Parameters.AddWithValue("tipo", tipo!);
        cmd.Parameters.AddWithValue("cant", m.Cantidad);
        cmd.Parameters.AddWithValue("motivo", (object?)m.Motivo ?? DBNull.Value);
        var idMov = (int)(await cmd.ExecuteScalarAsync())!;

        // El trigger ya actualizó el stock; lo consultamos para devolverlo y avisar
        await using var cmdStock = new NpgsqlCommand(
            "SELECT nombre, stock_actual, stock_minimo FROM productos WHERE id_producto = @prod", conn);
        cmdStock.Parameters.AddWithValue("prod", m.IdProducto);

        string nombre;
        int stock, minimo;
        await using (var rs = await cmdStock.ExecuteReaderAsync())
        {
            await rs.ReadAsync();
            nombre = rs.GetString(0);
            stock = rs.GetInt32(1);
            minimo = rs.GetInt32(2);
        }

        await Avisar(hub, $"{nombre}: {tipo!.ToLowerInvariant()} de {m.Cantidad} (stock {stock})", stock <= minimo);

        return Results.Created("/movimientos", new
        {
            idMovimiento = idMov,
            mensaje = "Movimiento registrado",
            stockActual = stock
        });
    }
    catch (PostgresException ex) when (ex.SqlState == "P0001")
    {
        // Error lanzado por el RAISE EXCEPTION del trigger
        return Results.Conflict(new { error = ex.MessageText });
    }
    catch (PostgresException ex) when (ex.SqlState == "23503")
    {
        return Results.NotFound(new { error = $"No existe el producto con id {m.IdProducto}" });
    }
});

app.MapGet("/movimientos", async (int? idProducto) =>
    Results.Ok(await ObtenerMovimientos(connString, idProducto, null)));

// =====================================================================
//  CATEGORÍAS
// =====================================================================
app.MapGet("/categorias", async () =>
{
    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand(
        "SELECT id_categoria, nombre, descripcion FROM categorias ORDER BY id_categoria", conn);
    await using var r = await cmd.ExecuteReaderAsync();

    var lista = new List<Categoria>();
    while (await r.ReadAsync())
        lista.Add(new Categoria(r.GetInt32(0), r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2)));
    return Results.Ok(lista);
});

app.MapPost("/categorias", async (CategoriaNueva c) =>
{
    var errores = ValidarCategoria(c);
    if (errores.Count > 0)
        return Results.BadRequest(new { errores });

    try
    {
        await using var conn = new NpgsqlConnection(connString);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "INSERT INTO categorias (nombre, descripcion) VALUES (@n, @d) RETURNING id_categoria", conn);
        cmd.Parameters.AddWithValue("n", c.Nombre!.Trim());
        cmd.Parameters.AddWithValue("d", (object?)c.Descripcion ?? DBNull.Value);
        var id = (int)(await cmd.ExecuteScalarAsync())!;
        return Results.Created($"/categorias/{id}", new { idCategoria = id, mensaje = "Categoria creada" });
    }
    catch (PostgresException ex) when (ex.SqlState == "23505")
    {
        return Results.Conflict(new { error = "Ya existe una categoria con ese nombre." });
    }
});

app.MapPut("/categorias/{id:int}", async (int id, CategoriaNueva c) =>
{
    var errores = ValidarCategoria(c);
    if (errores.Count > 0)
        return Results.BadRequest(new { errores });

    try
    {
        await using var conn = new NpgsqlConnection(connString);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "UPDATE categorias SET nombre = @n, descripcion = @d WHERE id_categoria = @id", conn);
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("n", c.Nombre!.Trim());
        cmd.Parameters.AddWithValue("d", (object?)c.Descripcion ?? DBNull.Value);

        if (await cmd.ExecuteNonQueryAsync() == 0)
            return Results.NotFound(new { error = $"No existe la categoria con id {id}" });
        return Results.Ok(new { mensaje = "Categoria actualizada" });
    }
    catch (PostgresException ex) when (ex.SqlState == "23505")
    {
        return Results.Conflict(new { error = "Ya existe una categoria con ese nombre." });
    }
});

app.MapDelete("/categorias/{id:int}", async (int id) =>
{
    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand("DELETE FROM categorias WHERE id_categoria = @id", conn);
    cmd.Parameters.AddWithValue("id", id);

    if (await cmd.ExecuteNonQueryAsync() == 0)
        return Results.NotFound(new { error = $"No existe la categoria con id {id}" });
    return Results.Ok(new { mensaje = "Categoria eliminada" });
});

// =====================================================================
//  PROVEEDORES
// =====================================================================
app.MapGet("/proveedores", async () =>
{
    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand(
        "SELECT id_proveedor, nombre_empresa, contacto_nombre, telefono, email, direccion FROM proveedores ORDER BY id_proveedor", conn);
    await using var r = await cmd.ExecuteReaderAsync();

    var lista = new List<Proveedor>();
    while (await r.ReadAsync())
        lista.Add(new Proveedor(
            r.GetInt32(0), r.GetString(1),
            r.IsDBNull(2) ? null : r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3),
            r.IsDBNull(4) ? null : r.GetString(4), r.IsDBNull(5) ? null : r.GetString(5)));
    return Results.Ok(lista);
});

app.MapPost("/proveedores", async (ProveedorNuevo p) =>
{
    var errores = ValidarProveedor(p);
    if (errores.Count > 0)
        return Results.BadRequest(new { errores });

    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand(@"
        INSERT INTO proveedores (nombre_empresa, contacto_nombre, telefono, email, direccion)
        VALUES (@e, @c, @t, @m, @d) RETURNING id_proveedor", conn);
    cmd.Parameters.AddWithValue("e", p.NombreEmpresa!.Trim());
    cmd.Parameters.AddWithValue("c", (object?)p.ContactoNombre ?? DBNull.Value);
    cmd.Parameters.AddWithValue("t", (object?)p.Telefono ?? DBNull.Value);
    cmd.Parameters.AddWithValue("m", (object?)Nulo(p.Email) ?? DBNull.Value);
    cmd.Parameters.AddWithValue("d", (object?)p.Direccion ?? DBNull.Value);
    var id = (int)(await cmd.ExecuteScalarAsync())!;
    return Results.Created($"/proveedores/{id}", new { idProveedor = id, mensaje = "Proveedor creado" });
});

app.MapPut("/proveedores/{id:int}", async (int id, ProveedorNuevo p) =>
{
    var errores = ValidarProveedor(p);
    if (errores.Count > 0)
        return Results.BadRequest(new { errores });

    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand(@"
        UPDATE proveedores
        SET nombre_empresa = @e, contacto_nombre = @c, telefono = @t, email = @m, direccion = @d
        WHERE id_proveedor = @id", conn);
    cmd.Parameters.AddWithValue("id", id);
    cmd.Parameters.AddWithValue("e", p.NombreEmpresa!.Trim());
    cmd.Parameters.AddWithValue("c", (object?)p.ContactoNombre ?? DBNull.Value);
    cmd.Parameters.AddWithValue("t", (object?)p.Telefono ?? DBNull.Value);
    cmd.Parameters.AddWithValue("m", (object?)Nulo(p.Email) ?? DBNull.Value);
    cmd.Parameters.AddWithValue("d", (object?)p.Direccion ?? DBNull.Value);

    if (await cmd.ExecuteNonQueryAsync() == 0)
        return Results.NotFound(new { error = $"No existe el proveedor con id {id}" });
    return Results.Ok(new { mensaje = "Proveedor actualizado" });
});

app.MapDelete("/proveedores/{id:int}", async (int id) =>
{
    await using var conn = new NpgsqlConnection(connString);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand("DELETE FROM proveedores WHERE id_proveedor = @id", conn);
    cmd.Parameters.AddWithValue("id", id);

    if (await cmd.ExecuteNonQueryAsync() == 0)
        return Results.NotFound(new { error = $"No existe el proveedor con id {id}" });
    return Results.Ok(new { mensaje = "Proveedor eliminado" });
});

// =====================================================================
//  REPORTE PDF: inventario actual + últimos movimientos (solo Admin)
// =====================================================================
app.MapGet("/reportes/inventario", async () =>
{
    var productos = new List<Producto>();
    await using (var conn = new NpgsqlConnection(connString))
    {
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(SelectProductos + " ORDER BY p.nombre", conn);
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
            productos.Add(LeerProducto(reader));
    }

    var movs = await ObtenerMovimientos(connString, null, 30);
    var bajos = productos.Count(p => p.StockActual <= p.StockMinimo);

    var pdf = Document.Create(doc =>
    {
        doc.Page(page =>
        {
            page.Size(PageSizes.A4.Landscape());
            page.Margin(30);
            page.DefaultTextStyle(t => t.FontSize(10));

            page.Header().Column(col =>
            {
                col.Item().Text("Reporte de inventario - Papelería").FontSize(18).Bold();
                col.Item().Text($"Generado: {DateTime.Now:dd/MM/yyyy HH:mm}").FontSize(9);
            });

            page.Content().PaddingVertical(10).Column(col =>
            {
                // ---- Inventario actual ----
                col.Item().PaddingBottom(8)
                    .Text($"Total de productos: {productos.Count}   |   Bajo el mínimo: {bajos}").Bold();

                col.Item().Table(table =>
                {
                    table.ColumnsDefinition(c =>
                    {
                        c.ConstantColumn(30);
                        c.RelativeColumn(4);
                        c.RelativeColumn(2);
                        c.RelativeColumn(3);
                        c.ConstantColumn(70);
                        c.ConstantColumn(50);
                        c.ConstantColumn(50);
                    });

                    table.Header(h =>
                    {
                        h.Cell().Element(Encabezado).Text("ID");
                        h.Cell().Element(Encabezado).Text("Producto");
                        h.Cell().Element(Encabezado).Text("Categoría");
                        h.Cell().Element(Encabezado).Text("Proveedor");
                        h.Cell().Element(Encabezado).Text("Precio venta");
                        h.Cell().Element(Encabezado).Text("Stock");
                        h.Cell().Element(Encabezado).Text("Mínimo");
                    });

                    foreach (var p in productos)
                    {
                        var bajo = p.StockActual <= p.StockMinimo;
                        table.Cell().Element(c => Celda(c, bajo)).Text(p.IdProducto.ToString());
                        table.Cell().Element(c => Celda(c, bajo)).Text(p.Nombre);
                        table.Cell().Element(c => Celda(c, bajo)).Text(p.Categoria ?? "-");
                        table.Cell().Element(c => Celda(c, bajo)).Text(p.Proveedor ?? "-");
                        table.Cell().Element(c => Celda(c, bajo)).Text($"${p.PrecioVenta:N2}");
                        table.Cell().Element(c => Celda(c, bajo)).Text(p.StockActual.ToString());
                        table.Cell().Element(c => Celda(c, bajo)).Text(p.StockMinimo.ToString());
                    }
                });

                // ---- Historial de movimientos ----
                col.Item().PaddingTop(20).Text("Últimos movimientos de inventario").FontSize(13).Bold();

                if (movs.Count == 0)
                {
                    col.Item().PaddingTop(6).Text("Aún no hay movimientos registrados.");
                }
                else
                {
                    col.Item().PaddingTop(6).Table(table =>
                    {
                        table.ColumnsDefinition(c =>
                        {
                            c.ConstantColumn(95);
                            c.RelativeColumn(3);
                            c.ConstantColumn(60);
                            c.ConstantColumn(55);
                            c.RelativeColumn(4);
                        });

                        table.Header(h =>
                        {
                            h.Cell().Element(Encabezado).Text("Fecha");
                            h.Cell().Element(Encabezado).Text("Producto");
                            h.Cell().Element(Encabezado).Text("Tipo");
                            h.Cell().Element(Encabezado).Text("Cantidad");
                            h.Cell().Element(Encabezado).Text("Motivo");
                        });

                        foreach (var mv in movs)
                        {
                            // Neon guarda la hora en UTC: se convierte a la hora local del servidor
                            var fecha = DateTime.SpecifyKind(mv.FechaMovimiento, DateTimeKind.Utc)
                                .ToLocalTime().ToString("dd/MM/yyyy HH:mm");
                            table.Cell().Element(c => Celda(c, false)).Text(fecha);
                            table.Cell().Element(c => Celda(c, false)).Text(mv.Producto);
                            table.Cell().Element(c => Celda(c, false)).Text(mv.TipoMovimiento);
                            table.Cell().Element(c => Celda(c, false)).Text(mv.Cantidad.ToString());
                            table.Cell().Element(c => Celda(c, false)).Text(mv.Motivo ?? "-");
                        }
                    });
                }
            });

            page.Footer().AlignCenter().Text(t =>
            {
                t.Span("Página ");
                t.CurrentPageNumber();
            });
        });
    }).GeneratePdf();

    return Results.File(pdf, "application/pdf", "reporte_inventario.pdf");
});

// =====================================================================
//  TIEMPO REAL (WebSocket con SignalR; requiere sesión iniciada)
// =====================================================================
app.MapHub<InventarioHub>("/hub").RequireAuthorization();

app.Run();

// =====================================================================
//  FUNCIONES AUXILIARES
// =====================================================================
static Producto LeerProducto(NpgsqlDataReader r) => new(
    r.GetInt32(0),
    r.IsDBNull(1) ? null : r.GetString(1),
    r.GetString(2),
    r.IsDBNull(3) ? null : r.GetString(3),
    r.IsDBNull(4) ? null : r.GetString(4),
    r.IsDBNull(5) ? null : r.GetString(5),
    r.GetDecimal(6),
    r.GetDecimal(7),
    r.GetInt32(8),
    r.GetInt32(9));

static async Task<List<MovimientoVer>> ObtenerMovimientos(string cs, int? idProducto, int? limite)
{
    var sql = @"
        SELECT h.id_movimiento, h.id_producto, p.nombre, h.tipo_movimiento,
               h.cantidad, h.fecha_movimiento, h.motivo
        FROM historial_inventario h
        JOIN productos p ON h.id_producto = p.id_producto"
        + (idProducto.HasValue ? " WHERE h.id_producto = @p" : "")
        + " ORDER BY h.id_movimiento DESC"
        + (limite.HasValue ? " LIMIT @l" : "");

    await using var conn = new NpgsqlConnection(cs);
    await conn.OpenAsync();
    await using var cmd = new NpgsqlCommand(sql, conn);
    if (idProducto.HasValue) cmd.Parameters.AddWithValue("p", idProducto.Value);
    if (limite.HasValue) cmd.Parameters.AddWithValue("l", limite.Value);
    await using var r = await cmd.ExecuteReaderAsync();

    var lista = new List<MovimientoVer>();
    while (await r.ReadAsync())
        lista.Add(new MovimientoVer(
            r.GetInt32(0), r.GetInt32(1), r.GetString(2), r.GetString(3),
            r.GetInt32(4), r.GetDateTime(5), r.IsDBNull(6) ? null : r.GetString(6)));
    return lista;
}

// Avisa a todas las sesiones abiertas que algo cambió
static Task Avisar(IHubContext<InventarioHub> hub, string mensaje, bool bajo = false) =>
    hub.Clients.All.SendAsync("cambio", new { mensaje, bajo });

// Texto vacío o solo espacios -> null (así UNIQUE solo aplica a valores reales)
static string? Nulo(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

static bool EmailValido(string email) =>
    email.Length <= 100 && Regex.IsMatch(email, @"^[^@\s]+@[^@\s]+\.[^@\s]+$");

static List<string> Validar(ProductoNuevo p)
{
    var errores = new List<string>();

    if (string.IsNullOrWhiteSpace(p.Nombre))
        errores.Add("El nombre es obligatorio.");
    else if (p.Nombre.Trim().Length > 150)
        errores.Add("El nombre no puede pasar de 150 caracteres.");

    if (p.CodigoBarras is { Length: > 50 })
        errores.Add("El código de barras no puede pasar de 50 caracteres.");

    if (p.PrecioCompra < 0 || p.PrecioCompra > 1000000)
        errores.Add("El precio de compra debe estar entre 0 y 1,000,000.");
    if (p.PrecioVenta < 0 || p.PrecioVenta > 1000000)
        errores.Add("El precio de venta debe estar entre 0 y 1,000,000.");
    if (p.PrecioVenta < p.PrecioCompra)
        errores.Add("El precio de venta no puede ser menor al de compra.");
    if (p.StockMinimo < 0 || p.StockMinimo > 100000)
        errores.Add("El stock mínimo debe estar entre 0 y 100,000.");

    return errores;
}

static List<string> ValidarCategoria(CategoriaNueva c)
{
    var errores = new List<string>();
    if (string.IsNullOrWhiteSpace(c.Nombre))
        errores.Add("El nombre es obligatorio.");
    else if (c.Nombre.Trim().Length > 100)
        errores.Add("El nombre no puede pasar de 100 caracteres.");
    return errores;
}

static List<string> ValidarProveedor(ProveedorNuevo p)
{
    var errores = new List<string>();
    if (string.IsNullOrWhiteSpace(p.NombreEmpresa))
        errores.Add("El nombre de la empresa es obligatorio.");
    else if (p.NombreEmpresa.Trim().Length > 150)
        errores.Add("El nombre de la empresa no puede pasar de 150 caracteres.");
    if (p.ContactoNombre is { Length: > 100 })
        errores.Add("El nombre de contacto no puede pasar de 100 caracteres.");
    if (p.Telefono is { Length: > 20 })
        errores.Add("El telefono no puede pasar de 20 caracteres.");
    if (!string.IsNullOrWhiteSpace(p.Email) && !EmailValido(p.Email.Trim()))
        errores.Add("El email no es valido (ejemplo: nombre@dominio.com, maximo 100 caracteres).");
    return errores;
}

static List<string> ValidarUsuario(UsuarioNuevo u)
{
    var errores = new List<string>();

    if (string.IsNullOrWhiteSpace(u.Correo))
        errores.Add("El correo es obligatorio.");
    else if (!EmailValido(u.Correo.Trim()))
        errores.Add("El correo no es valido (ejemplo: nombre@dominio.com, maximo 100 caracteres).");

    if (string.IsNullOrEmpty(u.Password))
        errores.Add("La contraseña es obligatoria.");
    else if (u.Password.Length < 8 || u.Password.Length > 72)
        errores.Add("La contraseña debe tener entre 8 y 72 caracteres.");

    var rol = u.Rol?.Trim().ToUpperInvariant();
    if (rol is not ("ADMIN" or "VENDEDOR" or "ALMACENISTA"))
        errores.Add("El rol debe ser ADMIN, VENDEDOR o ALMACENISTA.");

    return errores;
}

static IContainer Encabezado(IContainer c) =>
    c.Background(Colors.Grey.Lighten2).Padding(4).DefaultTextStyle(t => t.Bold());

static IContainer Celda(IContainer c, bool bajo) =>
    c.Background(bajo ? Colors.Red.Lighten4 : Colors.White)
     .BorderBottom(1).BorderColor(Colors.Grey.Lighten2).Padding(4);

// =====================================================================
//  MODELOS
// =====================================================================
class InventarioHub : Hub { }

record Categoria(int IdCategoria, string Nombre, string? Descripcion);
record CategoriaNueva(string? Nombre, string? Descripcion);

record Proveedor(int IdProveedor, string NombreEmpresa, string? ContactoNombre,
                 string? Telefono, string? Email, string? Direccion);
record ProveedorNuevo(string? NombreEmpresa, string? ContactoNombre,
                      string? Telefono, string? Email, string? Direccion);

record Producto(
    int IdProducto, string? CodigoBarras, string Nombre, string? Descripcion,
    string? Categoria, string? Proveedor,
    decimal PrecioCompra, decimal PrecioVenta, int StockActual, int StockMinimo);

record ProductoNuevo(
    string? CodigoBarras, string? Nombre, string? Descripcion,
    int? IdCategoria, int? IdProveedor,
    decimal PrecioCompra, decimal PrecioVenta, int StockMinimo);

record MovimientoNuevo(int IdProducto, string? TipoMovimiento, int Cantidad, string? Motivo);

record MovimientoVer(
    int IdMovimiento, int IdProducto, string Producto, string TipoMovimiento,
    int Cantidad, DateTime FechaMovimiento, string? Motivo);

record UsuarioNuevo(string? Correo, string? Password, string? Rol);

record UsuarioVer(int IdUsuario, string Correo, string Rol, bool Activo, DateTime FechaCreacion);

record LoginRequest(string? Correo, string? Password);