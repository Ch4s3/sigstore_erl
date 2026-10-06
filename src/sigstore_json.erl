%% @doc JSON decoding through a configurable module (SPEC.md §8.5).
%%
%% Callers choose the decoder with `#{json_module => Module}' in the config
%% map; the default is OTP's own `json' (OTP 27+). `Module' must provide
%% `decode/1' with OTP `json' semantics: objects as maps with binary keys,
%% arrays as lists, strings as binaries, `true | false | null' atoms, and an
%% exception on invalid input. On OTP 25/26, where `json' does not exist,
%% the host passes a compatible module (hex_core polyfills one).
%%
%% Only decoding goes through `Module'. Every byte of JSON this library
%% emits is produced by `sigstore_jcs' (RFC 8785), which needs no codec.
-module(sigstore_json).

-export([decode/2, default_module/0, strip_nulls/1]).

-export_type([value/0]).

-type value() ::
    #{binary() => value()} | [value()] | binary() | integer() | float() | boolean() | null.

-define(DEFAULT, json).

-spec default_module() -> module().
default_module() -> ?DEFAULT.

%% @doc Decode `Bin' with the configured module. The module is called
%% dynamically, so this compiles and passes xref/dialyzer on OTP 25/26.
-spec decode(map(), binary()) -> {ok, value()} | {error, {json, term()}}.
decode(Config, Bin) when is_map(Config), is_binary(Bin) ->
    Mod = maps:get(json_module, Config, ?DEFAULT),
    case available(Mod) of
        false ->
            {error, {json, {unavailable, Mod}}};
        true ->
            try Mod:decode(Bin) of
                V -> {ok, strip_nulls(V)}
            catch
                error:Reason -> {error, {json, {invalid, Reason}}}
            end
    end.

available(Mod) when is_atom(Mod) ->
    case code:ensure_loaded(Mod) of
        {module, Mod} -> erlang:function_exported(Mod, decode, 1);
        _ -> false
    end;
available(_) ->
    false.

%% @doc Proto3 JSON: `null' means "field not set". Remove null-valued object
%% members recursively so parsers only ever see present or absent fields.
-spec strip_nulls(value()) -> value().
strip_nulls(M) when is_map(M) -> maps:fold(fun strip_member/3, #{}, M);
strip_nulls(L) when is_list(L) -> [strip_nulls(V) || V <- L];
strip_nulls(V) -> V.

strip_member(_K, null, Acc) -> Acc;
strip_member(K, V, Acc) -> Acc#{K => strip_nulls(V)}.
