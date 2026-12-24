-- +goose Up
ALTER TABLE apps ADD COLUMN auth_methods TEXT NOT NULL DEFAULT '["secret"]';

-- +goose Down
ALTER TABLE apps DROP COLUMN auth_methods;
