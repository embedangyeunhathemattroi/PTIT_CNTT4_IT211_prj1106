package ra.demo.security.jwt;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import ra.demo.security.principal.CustomUserDetailsService;
import ra.demo.service.token.TokenBlacklistService;

import java.io.IOException;

@Component
@RequiredArgsConstructor
@Slf4j
public class JwtAuthFilter extends OncePerRequestFilter {

    private final JwtProvider jwtProvider;
    private final CustomUserDetailsService userDetailsService;
    private final TokenBlacklistService tokenBlacklistService;

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        String authHeader = request.getHeader("Authorization");

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = authHeader.substring(7);

        try {

            // 1. Validate JWT
            if (!jwtProvider.validate(token)) {
                filterChain.doFilter(request, response);
                return;
            }

            // 2. Kiểm tra Redis Blacklist
            if (tokenBlacklistService.isBlacklisted(token)) {

                log.warn("[JWT] Revoked token detected");

                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setContentType("application/json");

                response.getWriter().write("""
                        {
                          "status":401,
                          "error":"Unauthorized",
                          "message":"Token has been revoked"
                        }
                        """);

                return;
            }

            // 3. Lấy username từ JWT
            String username = jwtProvider.getUsername(token);

            // 4. Load user từ DB
            UserDetails userDetails =
                    userDetailsService.loadUserByUsername(username);

            // 5. Tạo Authentication
            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(
                            userDetails,
                            null,
                            userDetails.getAuthorities()
                    );

            authentication.setDetails(
                    new WebAuthenticationDetailsSource()
                            .buildDetails(request)
            );

            // 6. Đưa vào Security Context
            SecurityContextHolder.getContext()
                    .setAuthentication(authentication);

        } catch (Exception ex) {

            log.error("[JWT] Authentication error: {}", ex.getMessage());

            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setContentType("application/json");

            response.getWriter().write("""
                    {
                      "status":401,
                      "error":"Unauthorized",
                      "message":"Invalid token"
                    }
                    """);

            return;
        }

        filterChain.doFilter(request, response);
    }
}
