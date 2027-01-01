# Вход через Inno-ID для Go

Кнопка «Войти через Inno-ID» в вашем приложении: OAuth 2.0 и OpenID Connect,
код авторизации + PKCE, токены ES256.

```sh
go get github.com/Inno-Mart/oauth-go
```

## Вход

Создайте приложение в кабинете разработчика Inno-ID и укажите в нём адрес возврата (redirect URI).

```go
id, err := innoid.New(ctx, innoid.Config{
    ClientID:     os.Getenv("INNOID_CLIENT_ID"),
    ClientSecret: os.Getenv("INNOID_CLIENT_SECRET"), // пусто у публичных клиентов
    RedirectURL:  "https://example.com/auth/callback",
})

http.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
    id.Begin(w, r, r.URL.Query().Get("next"))
})

http.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
    tokens, person, next, err := id.Finish(w, r)
    if err != nil {
        // *innoid.CallbackError: человек отменил вход и т. п.
        http.Error(w, "sign-in failed", http.StatusBadRequest)
        return
    }
    // person.Subject — постоянный id человека, по нему ищите пользователя у себя.
    // person.Name, person.Email, person.Picture — профиль.
    _ = tokens
    http.Redirect(w, r, next, http.StatusFound)
})
```

По умолчанию запрашиваются `openid`, `profile` и `email`. Другие права укажите в `Scopes`
и включите у приложения: `phone` — телефон, `offline_access` — refresh-токен.

Без `Begin` и `Finish`: `AuthURL()` возвращает адрес и `Pending` (сохраните в сессии),
`Exchange(ctx, query, pending)` завершает вход.

## Дальше

- `Refresh(ctx, refreshToken)` — новые токены. Refresh-токен каждый раз меняется, храните его только на сервере.
- `UserInfo(ctx, accessToken)` — свежий профиль.
- `Revoke(ctx, token)` и `LogoutURL(idToken, postLogoutURL, state)` — выход.
- `BackchannelHandler(fn)` — если для приложения настроен OIDC back-channel logout: Inno-ID сообщает,
  что сессия человека закончилась.

## Лицензия

[MIT](LICENSE)
