package innoid

// Claims are what Inno-ID says about the person in the ID token or userinfo.
type Claims struct {
	Subject       string `json:"sub"`
	SessionID     string `json:"sid"`
	Name          string `json:"name"`
	GivenName     string `json:"given_name"`
	FamilyName    string `json:"family_name"`
	Picture       string `json:"picture"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Phone         string `json:"phone_number"`
	PhoneVerified bool   `json:"phone_number_verified"`
	Birthdate     string `json:"birthdate"`
	Gender        string `json:"gender"`
	Locale        string `json:"locale"`
	Zoneinfo      string `json:"zoneinfo"`
	AuthTime      int64  `json:"auth_time"`
	// AMR are the ways the person signed in: sms, pwd, otp, hwk, mfa, …
	AMR []string `json:"amr"`
}
