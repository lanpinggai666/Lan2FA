#pragma once
#include "OtpModels.h"
#include <string_view>
#include <vector>

namespace Lan2FA::Core
{
    struct ProviderTemplate
    {
        const char* id;             // matches Assets/Providers/[dark/]<id>.svg
        const char* displayName;
        const char* aliases;        // pipe-separated lowercase keywords
        const char* brandColorHex;
        OtpType defaultType;
        OtpAlgorithm defaultAlgorithm;
        int defaultDigits;
        int defaultPeriod;
        bool isSteam;
        const char* defaultGroup;
    };

    class ProviderCatalog
    {
    public:
        static const std::vector<ProviderTemplate>& GetAll();
        static const ProviderTemplate* FindById(std::string_view id);
        static const ProviderTemplate* MatchByIssuer(std::string_view issuerOrName);
    };
}
