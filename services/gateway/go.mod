module gateway

go 1.26.3

require (
	github.com/go-chi/chi/v5 v5.2.1
	github.com/redis/go-redis/v9 v9.23.0
	platform v0.0.0
)

replace platform => ../../platform

