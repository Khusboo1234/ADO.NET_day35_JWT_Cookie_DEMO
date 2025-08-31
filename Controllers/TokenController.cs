// TokenController.cs : This controller will helps us manage JWT tokens, so UI is not required 
//                      and it will be stateless

// Here is the todo for implementing this controller
// 1. Create a new controller named TokenController
// 2. Implement a method for generating JWT tokens
// 3. Implement a method for validating JWT tokens
// 4. Implement a method for refreshing JWT tokens
using JwtCookieDemo.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
namespace JwtCookieDemo.Controllers
{[ApiController]
    [Route("[controller]/[action]")]
    public class TokenController : ControllerBase
    {
        private readonly string _secretKey = "your_secret_key_here_efrfrfdgdfdhdgngfnfnfg"; // replace with secure key -- Length of secret key should be min 16 characters for HmacSha256
        private readonly string _issuer = "your_issuer_here";
        private readonly string _audience = "your_audience_here";

        // To generate token go on /Token/GenerateToken in Postman and for username and role use the body send in JSON format eg: { "username": "testuser", "role": "Admin" }
        // For curl command
        // curl -X POST https://localhost:5001/Token/GenerateToken -H "Content-Type: application/json" -d "{ \"username\": \"testuser\", \"role\": \"Admin\" }"
        [HttpPost]
        public IActionResult GenerateToken([FromBody] TokenRequest request)
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.Name, request.Username),
                new Claim(ClaimTypes.Role, request.Role)
            };

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_secretKey));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var token = new JwtSecurityToken(
                issuer: _issuer,
                audience: _audience,
                claims: claims,
                expires: DateTime.Now.AddMinutes(30),
                signingCredentials: creds
            );

            var tokenString = new JwtSecurityTokenHandler().WriteToken(token);

            // 🔹 Store JWT in HttpOnly cookie
            Response.Cookies.Append("jwt", tokenString, new CookieOptions
            {
                HttpOnly = true,
                Secure = true, // set true in production (requires HTTPS)
                SameSite = SameSiteMode.Strict,
                Expires = DateTimeOffset.Now.AddMinutes(30)
            });

            return Ok(new { message = "Token generated and stored in cookie." });
        }

        // Validate token from cookie go on /Token/ValidateToken in Postman

        [HttpPost]
        public IActionResult ValidateToken()
        {
            if (!Request.Cookies.TryGetValue("jwt", out string? token))
            {
                return Unauthorized(new { valid = false, message = "No token found in cookie." });
            }

            var tokenHandler = new JwtSecurityTokenHandler();
            var key = Encoding.UTF8.GetBytes(_secretKey);

            try
            {
                tokenHandler.ValidateToken(token, new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidateAudience = true,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    ValidIssuer = _issuer,
                    ValidAudience = _audience,
                    IssuerSigningKey = new SymmetricSecurityKey(key)
                }, out SecurityToken validatedToken);

                return Ok(new { valid = true });
            }
            catch
            {
                return Unauthorized(new { valid = false, message = "Invalid or expired token." });
            }
        }


        // For refreshing token go on /Token/RefreshToken in Postman
        [HttpPost]
        public IActionResult RefreshToken()
        {
            if (!Request.Cookies.TryGetValue("jwt", out string? token))
            {
                return Unauthorized(new { valid = false, message = "No token found in cookie." });
            }

            var tokenHandler = new JwtSecurityTokenHandler();
            var key = Encoding.UTF8.GetBytes(_secretKey);

            try
            {
                tokenHandler.ValidateToken(token, new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidateAudience = true,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    ValidIssuer = _issuer,
                    ValidAudience = _audience,
                    IssuerSigningKey = new SymmetricSecurityKey(key)
                }, out SecurityToken validatedToken);

                // Create a new token
                var newToken = new JwtSecurityToken(
                    issuer: _issuer,
                    audience: _audience,
                    claims: ((JwtSecurityToken)validatedToken).Claims,
                    expires: DateTime.Now.AddMinutes(30),
                    signingCredentials: new SigningCredentials(new SymmetricSecurityKey(key), SecurityAlgorithms.HmacSha256)
                );

                var newTokenString = new JwtSecurityTokenHandler().WriteToken(newToken);

                // Replace cookie
                Response.Cookies.Append("jwt", newTokenString, new CookieOptions
                {
                    HttpOnly = true,
                    Secure = true,
                    SameSite = SameSiteMode.Strict,
                    Expires = DateTimeOffset.Now.AddMinutes(30)
                });

                return Ok(new { message = "Token refreshed and stored in cookie." });
            }
            catch
            {
                return Unauthorized(new { valid = false, message = "Invalid or expired token." });
            }
        }

        // For logging out go on /Token/Logout in Postman
        [HttpPost]
        public IActionResult Logout()
        {
            Response.Cookies.Delete("jwt");
            return Ok(new { message = "Token deleted from cookie (logged out)." });
        }
    }

    public class TokenRequest
    {
        public string Username { get; set; }
        public string Role { get; set; }
    }
    /* [ApiController]
[Route("[controller]/[action]")]
public class TokenController : ControllerBase
{
    private readonly IConfiguration _configuration; // Inject IConfiguration in constructor so that we can access appsettings.json

    public TokenController(IConfiguration configuration) //Here we are injecting IConfiguration for accessing appsettings.json
    {
        _configuration = configuration;
    }//Here i want to implement the methods for managing JWT tokens ie GetTokens() with hard coded user , roles and dept values
    [HttpGet]
    public IActionResult GetTokens()
    {
        var token = GenerateJwtToken("JohnDoe", "Admin", "IT");
        return Ok(new { token });
    }
    //to call GenerateJwtToken() we can use below method as eg 
    //token/GenerateJwtToken
    private string GenerateJwtToken(string username, string role, string department)
    {
        var claims = new[]
        {
            new Claim(ClaimTypes.Name, username),
            new Claim(ClaimTypes.Role, role),
            new Claim("department", department)
        };      
             var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("Your_Secret_Key_Here"));
        //Here we are creating a symmetric security key
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
        // use HMAC SHA256 algorithm HMACSHA256 is a symmetric encryption algorithm
                    //Here we are creating a JWT token string that can be used for authentication
        //Here we can use cookie authentication as well by following steps
        //Step 1: Create a cookie with the JWT token
        // var cookieOptions = new CookieOptions
        // {
        //     HttpOnly = true,
        //     Expires = DateTimeOffset.UtcNow.AddMinutes(30)
        // };
        // Response.Cookies.Append("jwt", token, cookieOptions);
                  // Step 2: Return the JWT token as a response
        // return Ok(new { token });
        // Step 3: Use the JWT token for authentication in subsequent requests

        var token = new JwtSecurityToken(
            issuer: _configuration["Jwt:Issuer"], // this is referenced from appsettings.json using _configuration
            audience: _configuration["Jwt:Audience"],
            claims: claims,
            expires: DateTime.Now.AddMinutes(30), // duration of token validity
            signingCredentials: creds
        );
        //finally we can use it 
        return new JwtSecurityTokenHandler().WriteToken(token);
        // returning the token as string so that it can be used in the authorization header of http requests
    }
}
*/
}